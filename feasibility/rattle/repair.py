"""Native checking and narrow repairs for a frozen, reviewed port."""
from difflib import unified_diff
from hashlib import sha256
import re
import shutil
import subprocess
from time import monotonic

from build_gate import digest, executable, invocation, require, snapshot, strict
from emit import PIN, check_tree
from exchange import INVARIANT, TARGETS, identity, materialize, read_tree, repair, validate_patch
from proof import hashes
import replay
import adapter
import repair_packet
import scaffold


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
    start = 0
    for match in re.finditer(r'^    goal ([^,\n]+), line (\d+) : (.*)$', block, re.M):
        # Export just the goal and nearby symbolic facts, not the raw tool log.
        facts = re.findall(r'^      ([\w-]+ : .+)$', block[start:match.start()], re.M)
        start = match.end()
        goals.append(dict(name=match[1], file=source[1], line=int(match[2]),
                          function_line=int(source[2]), function_column=int(source[3]),
                          statement=match[3], facts=facts))
    return ('obligation', repair_packet.sanitize_goals(goals)) if goals else ('tool', [])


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


def _proposal(args, home, original, review, files, packet, payload, deadline, result):
    remaining = deadline - monotonic()
    if remaining <= 0:
        result.update(category='budget')
        return None
    try:
        raw = adapter.invoke(args.repair_exec, payload, min(float(args.repair_timeout), remaining))
    except adapter.ExecTimeout:
        result.update(category='budget', rejected_proposal='exec_timeout')
        return None
    except adapter.Oversize:
        result.update(category='tool', rejected_proposal='oversize_payload')
        return None
    except ValueError:
        result.update(category='tool', rejected_proposal='exec_failed')
        return None
    reason = 'protected_file'
    try:
        require(read_tree(home / 'candidate') == original, reason)
        reason = 'invalid_json'
        reply = strict(raw)
        reason = 'invalid_envelope'
        require(isinstance(reply, dict) and set(reply) == {'run', 'base', 'files'}, reason)
        edits = reply['files']
        require(isinstance(edits, dict) and edits and all(type(v) is str for v in edits.values()), reason)
        reason = 'wrong_run_or_base'
        require(reply['run'] == packet['run'] and reply['base'] == identity(files), reason)
        reason = 'protected_file'
        require(edits.keys() <= packet['editable'].keys(), reason)
        reason = 'unchanged_files'
        require(all(v != packet['files'][k] for k, v in edits.items()), reason)
        reason = 'invalid_syntax'
        candidate = files | {k: v.encode() for k, v in edits.items()}
        reason = 'forbidden_policy'
        scaffold.validate_candidate(args.cli, review, candidate, home.name)
        return candidate
    except (ValueError, TypeError, RecursionError, OSError, subprocess.SubprocessError):
        result.update(category='rejected_patch', rejected_proposal=reason, proof='fail')
        return None


def _probe(args, home, review, files, result, folder, root, tree, deadline, symbol):
    original = files
    seen = set()
    previous = None
    for attempt in range(1, args.attempts + 1):
        if monotonic() >= deadline:
            result.update(category='budget')
            return None
        inputs = {k: v for k, v in files.items()
                  if k in ('.bazelversion', 'MODULE.bazel') or k.startswith(home.name + '/')}
        image = native_build(root, folder, tree, inputs, result, f'probe-{attempt}', deadline,
                             unit=symbol, candidate=identity(files), package=home.name)
        if image is not None:
            return files
        failed = result['builds'][-1]
        goals = failed['goals']
        result.update(category=failed['category'], goals=goals, proof='blocked')
        if failed['category'] != 'obligation' or not goals:
            return None
        result.update(proof='fail', category='tool')
        packet = repair_packet.packet(review, files, result['run'], attempt, args.attempts-attempt,
                                      max(0, int(deadline-monotonic())), goals)
        payload = repair_packet.bounded(packet)
        path = folder / f'goal-packet-{attempt}.json'
        path.write_bytes(payload)
        result.update(goal_packet=path.name, goal_packet_sha256=digest(path), category='obligation',
                      next_action='Inspect the open goals and edit only the reviewed candidate regions.')
        fingerprint = packet['goal_fingerprint']
        state = (packet['base'], fingerprint)
        if previous == fingerprint or state in seen:
            result.update(category='repeated')
            return None
        seen.add(state)
        previous = fingerprint
        if not args.repair or not args.repair_exec:
            return None
        if attempt == args.attempts:
            result.update(category='budget')
            return None
        repaired = _proposal(args, home, original, review, files, packet, payload, deadline, result)
        if repaired is None:
            return None
        with (folder / f'repair-{attempt}.patch').open('x', encoding='utf-8') as patch:
            for key in sorted(packet['editable']):
                patch.writelines(unified_diff(files[key].decode().splitlines(True),
                                             repaired[key].decode().splitlines(True),
                                             fromfile='a/'+key, tofile='b/'+key))
        files = repaired


def prove_scaffold(args, home, folder, review_tree, files, result, deadline, root):
    """M14 full verification: hermetic Rust reference, witness check, protected refute proof,
    full Bazel proof of `unit-<fn_name>`, and binary wire differential replay."""
    import json

    tree = check_tree(args.tree)
    task = json.loads(review_tree['task.json'])
    meta = strict(review_tree['meta.json'])
    slug = meta['unit_slug']
    require(slug == home.name == task['unit'], 'unit mismatch')
    fn_name = meta['fn_name']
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
    scaffold.validate_candidate(args.cli, review_tree, files, home.name)
    files = _probe(args, home, review_tree, files, result, folder, root, tree, deadline, diag_symbol)
    if files is None:
        return
    require(refute_inputs == {k: v for k, v in files.items()
                              if k in ('.bazelversion', 'MODULE.bazel') or k.startswith(refute_pkg+'/')},
            'changed refutation inputs')

    # 5. Freeze candidate under unique `frozen/<run>/` label and run final build.
    result.update(category='final', proof='blocked', goals=[], frozen=hashes(files))
    materialize(folder / 'frozen', files)
    prefix = f"frozen/{result['run']}/"
    final_inputs = {
        (prefix + k if k.startswith(f'{slug}/') else k): v
        for k, v in files.items()
        if k in ('.bazelversion', 'MODULE.bazel') or k.startswith(slug+'/')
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
