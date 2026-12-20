"""Native Rattle projects. No legacy reference is inferred or executed."""
import argparse
from contextlib import contextmanager
from difflib import unified_diff
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_gate import digest, require
from callers import impact
from demo import PROJECT, revision, save
from emit import PIN, check_tree
from exchange import identity, materialize, regular
from inventory import inventory
from library import change, generate, recognize, requirements, source_files
from proof import hashes
from repair import native_build

ERRORS = (ValueError, OSError, subprocess.SubprocessError)


def parse():
    cli = argparse.ArgumentParser(allow_abbrev=False)
    commands = cli.add_subparsers(dest='command', required=True)
    for name in ('new', 'audit', 'strengthen', 'repair'):
        parser = commands.add_parser(name, allow_abbrev=False)
        parser.add_argument('directory', type=Path)
        parser.add_argument('--tree', type=Path)
        parser.add_argument('--work', type=Path)
        parser.add_argument('--json', action='store_true')
        if name == 'new':
            parser.add_argument('--requirements', required=True, type=Path)
        if name == 'audit':
            parser.add_argument('--symbol')
        if name == 'strengthen':
            parser.add_argument('--max-input', type=int)
    flags = [v.split('=')[0] for v in sys.argv[2:] if v.startswith('--')]
    if len(set(flags)) != len(flags):
        cli.error('duplicate option')
    args = cli.parse_args()
    if bool(args.tree) != bool(args.work):
        cli.error('explicit verification requires both --tree and --work')
    return args


def work_path(args):
    root = args.work.resolve()
    require(root == args.work.absolute(), 'use a real work path without links or ..')
    for protected in (args.directory.resolve(), args.tree.resolve(), PROJECT):
        require(not root.is_relative_to(protected) and not protected.is_relative_to(root),
                'use private work outside the project and both checkouts')
    return root


@contextmanager
def workspace(args):
    root = work_path(args)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077, 'need private 0700 work')
    fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not os.path.lexists(root / 'external'), 'move aside the reserved external directory')
        yield root
    finally:
        os.close(fd)


def observe(layout, image, folder, stage):
    """Only a published verdict image reaches this independent example checker."""
    program = folder / (stage + '.bin')
    program.write_bytes(image)
    program.chmod(0o500)
    checks = []
    if layout.library:
        spec = layout.spec
        expected = {x: min(x, spec['limit']) for x in range(256)}
        for x, y in spec['examples']:
            expected[x] = y
        x, bad = spec['counterexample']
        require(expected[x] != bad, 'negative example not discriminating')
        rows = ''.join(f'{i},{v}\n' for i, v in expected.items()) + f"max,{spec['limit']}\n"
        checks.append((b'', 0, rows.encode()))
        summary = dict(byte_inputs=256, declared=len(spec['examples']), rejected_example=[x, bad], maximum=True)
    else:
        # Mathematical examples, not Rust observations or a migration holdout.
        for data in (b'', b'\x00', b'\x00\x01\xff', bytes(4098), bytes([1])*4097, bytes([255])*4098):
            checks.append((data, 0, f'{sum(b != 0 for b in data)}\n'.encode()))
        checks.append((bytes(4099), 2, b''))
        summary = dict(sequence_inputs=6, overlong_rejection=True)
    for data, status, expected in checks:
        result = subprocess.run([program], input=data, capture_output=True, timeout=4, env={})
        require((result.returncode, result.stdout, result.stderr) == (status, expected, b''),
                'native example mismatch')
    require(digest(program) == sha256(image).hexdigest(), 'example executable changed')
    return summary


def check_stage(files, result, tree, folder, stage, deadline):
    layout = recognize(files)
    prefix = f"native/{result['run']}/{stage}/"
    # Relocate both packages together so that a changed spec rebuilds its consumer too.
    inputs = {}
    for name, data in files.items():
        if layout.library and name == 'observer/BUILD.bazel':
            label = f'//{layout.library}:'.encode()
            require(data.count(label) == 1, 'missing direct library dependency')
            data = data.replace(label, f'//{prefix}{layout.library}:'.encode())
        inputs[prefix + name if '/' in name else name] = data
    action = result[stage] = dict(inputs=hashes(files), build_inputs=hashes(inputs), proof='blocked',
                                  examples='not_run', assumptions=inventory(files)['assumptions'])
    image = native_build(folder.parent / 'external', folder, tree, inputs, result, stage, deadline,
                         unit=layout.unit, candidate=identity(files), package=prefix + layout.driver,
                         library=prefix + layout.library if layout.library else None)
    build = result['builds'][-1]
    if image is None:
        action.update(category=build['category'], goals=build['goals'],
                      proof='fail' if build['category'] == 'obligation' else 'blocked')
        return action
    action.update(proof='pass', examples='fail')
    action['observed'] = observe(layout, image, folder, stage)
    action['examples'] = 'pass'
    return action


def patch(before, after):
    return ''.join(line for name in sorted(before) for line in unified_diff(
        before[name].decode().splitlines(True), after[name].decode().splitlines(True),
        fromfile='a/' + name, tofile='b/' + name))


def verify(args, files, layout, result, folder):
    result.update(revision=revision(), upstream=PIN, builds=[])
    tree = check_tree(args.tree)
    result['compiler_sha256'] = digest(tree / 'rattle/build/rattle')
    deadline = monotonic() + 3600
    before = check_stage(files, result, tree, folder, 'original', deadline)
    save(folder / 'original.json', before)
    require(source_files(args.directory) == files, 'source changed during original build')
    if args.command == 'repair':
        require(before['proof'] == 'fail' and before.get('goals'),
                'repair requires a diagnosed failed proof, not a missing property or tool error')
    else:
        require(before['proof'] == 'pass', 'original proof failed or blocked')
    if args.command in ('strengthen', 'repair'):
        revised = change(layout, files, args.command, before.get('goals', []))
        delta = patch(files, revised)
        require(delta, 'empty patch')
        result['patch'] = delta
        (folder / 'proposal.patch').write_text(delta)
        after = check_stage(revised, result, tree, folder, 'revised', deadline)
        result['assumptions_changed'] = before['assumptions'] != after['assumptions']
        require(not result['assumptions_changed'], 'assumption inventory changed')
        require(after['proof'] == 'pass', 'revised proof failed or blocked')
        materialize(folder / 'project', revised)
    require(source_files(args.directory) == files and revision() == result['revision'] and
            digest(check_tree(tree) / 'rattle/build/rattle') == result['compiler_sha256'],
            'changed source, toolchain or checkout')
    result['status'] = 'pass'


def plan(args, layout, files, result):
    symbol = getattr(args, 'symbol', None) or f'{layout.library or layout.driver}::{layout.unit}'
    result.update(callers=impact(files, result['inventory'], symbol, closed=True),
                  exact_property='present' if layout.exact else 'missing', recognized=True)
    if args.command == 'strengthen':
        if args.max_input is not None:
            require(layout.library and 0 <= args.max_input <= 255, 'expected byte maximum for clamp')
            if args.max_input < 255:
                result['counterexample'] = dict(input=255, proposed_maximum=args.max_input,
                                                caller=layout.library + '::maximum')
                raise ValueError('incompatible precondition excludes a reachable input')
            raise ValueError('redundant precondition, byte inputs already stop at 255')
        require(not layout.broken, 'repair the broken proof first')
        proposed = change(layout, files, 'strengthen', [])
        result.update(proposal=patch(files, proposed),
                      counterexample=dict(input=1, permitted_by_bound=0, required=1))
    if args.command == 'repair':
        require(layout.broken, 'no recognized broken proof. Missing properties use strengthen')
        result['proposal'] = 'Diagnose the original proof before changing only its proof file.'


def execute(args, result):
    if args.command == 'new':
        spec = requirements(regular(args.requirements))
        require(args.directory.absolute() == args.directory.resolve(), 'use a new directory without links')
        if args.tree:
            work_path(args)
            require(not args.directory.resolve().is_relative_to(args.tree.resolve()),
                    'new project must be outside the toolchain')
        materialize(args.directory, generate(spec))
    omitted = []
    files = source_files(args.directory, omitted=omitted if args.command == 'audit' else None)
    result.update(inventory=inventory(files), recognized=False)
    if omitted:
        result['inventory']['excluded_paths'] = sorted(omitted)
    else:
        result['source'] = identity(files)
    try:
        require(not omitted, 'additional project files, static audit only')
        layout = recognize(files)
    except ValueError as exc:
        if args.command != 'audit' or args.tree:
            raise
        if args.symbol:
            result['callers'] = impact(files, result['inventory'], args.symbol)
        result.update(status='inspected', limitation=str(exc))
        return
    plan(args, layout, files, result)
    if not args.tree:
        result['status'] = {'new': 'generated', 'audit': 'inspected'}.get(args.command, 'proposed')
        return
    with workspace(args) as root:
        run = uuid4().hex
        folder = root / ('native-' + run)
        folder.mkdir()
        result.update(run=run, status='incomplete')
        save(folder / 'decision.json', result)
        start = monotonic()
        try:
            verify(args, files, layout, result, folder)
        except ERRORS as exc:
            result.update(status='fail', error=str(exc))
        result['seconds'] = round(monotonic() - start, 3)
        save(folder / 'decision.json', result)


def main():
    os.umask(0o077)
    args = parse()
    result = dict(schema=1, command=args.command, scope='exploratory', promotion='blocked',
                  legacy_comparison=dict(status='not_applicable', reason='native Rattle, no legacy baseline'),
                  original=dict(proof='not_run', examples='not_run'))
    try:
        execute(args, result)
    except ERRORS as exc:
        result.update(status='fail', error=str(exc))
    if args.json:
        print(json.dumps(result, sort_keys=True, ensure_ascii=False))
    else:
        print(f"{args.command}: {result['status']} (native only, promotion blocked)")
        for key in ('run', 'exact_property', 'callers', 'counterexample', 'proposal', 'patch', 'limitation', 'error'):
            if key in result:
                print(f'{key}: {result[key]}')
        if args.command == 'audit' and 'inventory' in result:
            print(json.dumps(result['inventory'], indent=2, ensure_ascii=False))
        for stage in ('original', 'revised'):
            if stage in result:
                action = result[stage]
                print(f"{stage}: proof={action['proof']} examples={action['examples']}")
                for goal in action.get('goals', []):
                    print(f"{goal['file']}:{goal['line']} {goal['name']}: {goal['statement']}")
    return int(result['status'] == 'fail')


if __name__ == '__main__':
    sys.exit(main())
