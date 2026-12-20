"""Native checking and narrow repairs for a frozen, reviewed port."""
from difflib import unified_diff
from hashlib import sha256
import re
import shutil
import subprocess
from time import monotonic

from build_gate import digest, executable, invocation, require, snapshot
from emit import PIN, check_tree
from exchange import INVARIANT, TARGETS, identity, materialize, repair, validate_patch
from proof import hashes
import replay


def diagnose(unit, status, text):
    if status in (-9, 33, 137) or re.search(r'OutOfMemory|out of memory|resource exhausted|pthread_create failed', text, re.I):
        return 'resource', []
    if re.search(r'not (yet )?supported|unsupported|not implemented', text, re.I):
        return 'unsupported', []
    marker = f'error: `{unit}` has goals'
    if status != 1 or marker not in text:
        return 'tool', []
    block = text.split(marker, 1)[1].split('\nerror:', 1)[0]
    source = re.search(r'--> ([-\w./]+\.rt):(\d+):(\d+)', block)
    if not source or source[1].startswith('/') or '..' in source[1].split('/'):
        return 'tool', []
    goals = []
    for match in re.finditer(r'^    goal ([^,\n]+), line (\d+) : (.*)$', block, re.M):
        # Export just the goal and nearby symbolic facts, not the raw tool log.
        facts = re.findall(r'^      ([\w-]+ : .+)$', block[:match.start()], re.M)
        goals.append(dict(name=match[1], file=source[1], line=int(match[2]),
                          function_line=int(source[2]), function_column=int(source[3]),
                          statement=match[3][:768], facts=[fact[:320] for fact in facts[-8:]]))
    return ('obligation', goals) if goals else ('tool', [])


def build(root, folder, tree, files, result, stage, deadline):
    unit = result['unit']
    validate_patch(unit, files)
    crate = TARGETS[unit]
    # Different output paths force downstream proof actions after incremental success.
    prefix = f"frozen/{result['run']}/" if stage == 'final' else ''
    inputs = {(prefix + k if k.startswith(crate + '/') else k): v for k, v in files.items()}
    return native_build(root, folder, tree, inputs, result, stage, deadline, unit=unit,
                        candidate=identity(files), package=prefix + crate)


def native_build(root, folder, tree, inputs, result, stage, deadline, *, unit, candidate,
                 package, library=None):
    """Shared full-project verifier. Callers first restrict and freeze the entire input tree."""
    artifact = f"{package}/{package.split('/')[-1]}"
    target = f"//{package}:{package.split('/')[-1]}"
    cmd = invocation(target)
    if library:
        cmd.append(f"//{library}:{library.split('/')[-1]}")
    cmd.insert(1, '--ignore_all_rc_files')
    cmd.insert(-1, f'--override_module=rattle={tree / "rattle"}')
    log = folder / f'{stage}.log'
    action = dict(stage=stage, target=target, candidate=candidate,
                  argv=[arg.replace(str(tree), '$TREE') for arg in cmd])
    result['builds'].append(action)
    materialize(root, inputs)
    try:
        require(snapshot(root) == inputs, 'unexpected native inputs')
        start = monotonic()
        with log.open('xb') as stream:
            status = subprocess.run(cmd, cwd=root, stdin=subprocess.DEVNULL, stdout=stream,
                                    stderr=subprocess.STDOUT, timeout=max(0, deadline-start)).returncode
        action.update(exit=status, seconds=round(monotonic()-start, 3), log_sha256=digest(log))
        require(snapshot(root) == inputs, 'inputs changed during proof')
        if status:
            with log.open('rb') as stream:
                text = stream.read(2**20).decode(errors='replace')
            category, goals = diagnose(unit, status, text)
            action.update(category=category, goals=goals)
            return None
        output = root / 'bazel-bin'
        if library:
            stem = output / library / library.split('/')[-1]
            artifacts = {}
            for extension in ('contracts', 'theorem', 'typing'):
                path = stem.with_suffix('.' + extension)
                require(path.stat().st_size > 0, 'empty library ' + extension)
                artifacts[extension] = digest(path)
            action['library'] = artifacts
        image = executable(0, output, artifact, result['compiler_sha256'])
        action.update(theorem_sha256=digest((output / artifact).with_suffix('.theorem')),
                      verdict_sha256=sha256(image).hexdigest())
        return image
    finally:
        shutil.rmtree(root)


def propose(unit, original, files, goals, folder, attempt):
    proposal = repair(unit, files, goals)
    if proposal is not None:
        diff = unified_diff(original[INVARIANT].decode().splitlines(True),
                            proposal[INVARIANT].decode().splitlines(True),
                            fromfile='a/' + INVARIANT, tofile='b/' + INVARIANT)
        (folder / f'repair-{attempt}.patch').write_text(''.join(diff))
    return proposal


def prove(args, home, folder, files, result, deadline, prior, root):
    tree = check_tree(args.tree)
    unit = args.unit
    original = files
    result.update(upstream=PIN, compiler_sha256=digest(tree / 'rattle/build/rattle'),
                  rustc=subprocess.check_output(['rustc', '-vV'], text=True).strip(),
                  options=dict(attempts=args.attempts, seconds=args.seconds, repair=args.repair),
                  builds=[], proof='not_run', replay='not_run')
    (folder / 'tree').write_text(str(tree))
    result['category'] = 'reference'
    result['record'] = replay.record(unit, folder)
    result['category'] = 'tool'
    previous = None
    if prior and all(prior.get(k) == result[k] for k in
                     ('submitted', 'review', 'revision', 'compiler_sha256')) and prior.get('goals'):
        # A stored diagnostic can suggest a narrow edit, never a verdict or a build flag.
        previous = (identity(files), prior['goals'])
        candidate = propose(unit, original, files, prior['goals'], folder, 0) if args.repair else None
        if candidate:
            files = candidate
            result['resumed_from'] = prior['run']
        elif prior['category'] == 'repeated':
            result.update(category='repeated', goals=prior['goals'],
                          next_action='Change the reviewed body or invariant before retrying.')
            return
    for attempt in range(1, args.attempts + 1):
        image = build(root, folder, tree, files, result, f'probe-{attempt}', deadline)
        if image is not None:
            break
        failed = result['builds'][-1]
        result.update(category=failed['category'], goals=failed['goals'], proof='fail')
        if not failed['goals']:
            result.update(proof='blocked', next_action='Inspect the private build log and toolchain. Do not edit the contract.')
            return
        signature = (identity(files), failed['goals'])
        if signature == previous:
            result.update(category='repeated', next_action='Two identical failures. Supply a new reviewed edit.')
            return
        previous = signature
        proposal = propose(unit, original, files, failed['goals'], folder, attempt)
        if not args.repair or proposal is None:
            result['next_action'] = ('Inspect the proposed invariant patch and rerun with --repair.' if proposal
                                     else 'Correct the pure body in candidate/. Rerun the same command.')
            return
        files = proposal
    else:
        result.update(category='budget', next_action='Resume with --repair and a larger budget or apply the saved patch.')
        return

    # A probe is never executable evidence. Freeze all inputs and check the whole target again.
    result.update(category='final', proof='blocked', goals=[], frozen=hashes(files))
    materialize(folder / 'frozen', files)
    image = build(root, folder, tree, files, result, 'final', deadline)
    if image is None:
        failed = result['builds'][-1]
        result.update(category=failed['category'], goals=failed['goals'], next_action='Inspect the final build log.')
        return
    program = folder / 'candidate'
    program.write_bytes(image)
    program.chmod(0o500)
    result.update(proof='pass', replay='fail', category='replay')
    observed = replay.compare(unit, folder, program, result['builds'][-1]['verdict_sha256'],
                              retired=home / 'retired')
    require(result['record'].items() <= observed.items(), 'recording changed')
    result.update(replay='pass', observed=observed, status='pass', category='complete',
                  next_action='Inspect the frozen files and verdict. No caller change authorized.')


def prove_scaffold(args, home, folder, review_tree, files, result, deadline, root):
    """M14 full verification: hermetic Rust reference, witness check, protected refute proof,
    full Bazel proof of `unit-<fn_name>`, and binary wire differential replay."""
    import json
    import scaffold

    tree = check_tree(args.tree)
    task = json.loads(review_tree['task.json'])
    slug = task['unit']
    fn_name = task['fn_name']
    diag_symbol = f'unit-{fn_name}'
    result.update(
        mode='scaffold',
        unit_key=task['unit_key'],
        fn_name=fn_name,
        upstream=PIN,
        cli_sha256=task['cli_sha256'],
        compiler_sha256=digest(tree / 'rattle/build/rattle'),
        options=dict(attempts=args.attempts, seconds=args.seconds, repair=args.repair),
        builds=[],
        proof='not_run',
        refute='not_run',
        replay='not_run',
    )
    (folder / 'tree').write_text(str(tree))

    # 1. Hermetic snapshot reference build (R1 + C1).
    result['category'] = 'reference'
    ref_bin, tc_meta = scaffold.build_reference_hermetic(args.cli, args.package_dir, review_tree, folder)
    result['toolchain'] = tc_meta
    result['rustc'] = tc_meta['rustc_version']

    # 2. Witness verification + deterministic binary public corpus recording (B11 + B7).
    result['record'] = scaffold.record_scaffold(args.cli, review_tree, ref_bin, folder)

    # 3. Standalone protected refutation library proof (`→ ⊥`, R2 + C2).
    result['category'] = 'contract'
    refute_pkg = f'{slug}_refute'
    refute_inputs = {
        k: v for k, v in files.items()
        if k in ('.bazelversion', 'MODULE.bazel') or k.startswith(f'{refute_pkg}/')
    }
    if not scaffold._build_refute_library(root, folder, tree, refute_inputs, result, 'refute', deadline, refute_pkg):
        result.update(
            refute='fail',
            proof='blocked',
            category='contract',
            next_action='Contract refutation proof failed: strengthen ensures or check witnesses in a fresh draft.',
        )
        return
    result['refute'] = 'pass'

    # 4. Probe build of candidate target (diagnostic symbol is `unit-<fn_name>` per Probe 5B).
    result['category'] = 'tool'
    scaffold.validate_candidate(args.cli, review_tree, files)
    probe_inputs = {
        k: v for k, v in files.items()
        if k in ('.bazelversion', 'MODULE.bazel') or k.startswith(f'{slug}/')
    }
    image = native_build(
        root, folder, tree, probe_inputs, result, 'probe-1', deadline,
        unit=diag_symbol, candidate=identity(files), package=slug,
    )
    if image is None:
        failed = result['builds'][-1]
        result.update(category=failed['category'], goals=failed['goals'], proof='fail')
        result['next_action'] = (
            'Inspect the reported proof goals and update candidate/src/unit.rt or candidate/proofs/.'
            if failed['goals']
            else 'Inspect the private build log and toolchain. Do not edit the contract.'
        )
        return

    # 5. Freeze candidate under unique `frozen/<run>/` label and run final build.
    result.update(category='final', proof='blocked', goals=[], frozen=hashes(files))
    materialize(folder / 'frozen', files)
    prefix = f"frozen/{result['run']}/"
    final_inputs = {
        (prefix + k if k.startswith(f'{slug}/') else k): v
        for k, v in probe_inputs.items()
    }
    image = native_build(
        root, folder, tree, final_inputs, result, 'final', deadline,
        unit=diag_symbol, candidate=identity(files), package=prefix + slug,
    )
    if image is None:
        failed = result['builds'][-1]
        result.update(category=failed['category'], goals=failed['goals'], next_action='Inspect the final build log.')
        return

    program = folder / 'candidate'
    program.write_bytes(image)
    program.chmod(0o500)

    # 6. Binary differential replay (public + 32 retired holdouts + negative probes + /dev/full).
    result.update(proof='pass', replay='fail', category='replay')
    observed = scaffold.compare_scaffold(
        args.cli, review_tree, ref_bin, program, result['builds'][-1]['verdict_sha256'],
        folder, home / 'retired',
    )
    result.update(
        replay='pass',
        observed=observed,
        status='pass',
        category='complete',
        next_action='Inspect the frozen files and verdict. No caller change authorized.',
    )
