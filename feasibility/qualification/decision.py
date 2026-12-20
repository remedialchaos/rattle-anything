"""Evaluate local evidence without issuing L5 or inheriting the candidate's policy."""
import argparse
import json
from pathlib import Path
from secrets import token_bytes
import sys
from tempfile import TemporaryDirectory

from checks import evaluate, require
from record import (COMPILER, FILES, HERE, IMAGE, PIN, controls, digest, hashes,
                    mutations, read_tree, replay, reviewed)
from repair import diagnose
from build_gate import invocation

THEOREM = 'f17b8b87b4f60adee74732675e0cf796f2c6a7fd2bb0355f155befb639effc4a'
SYMBOLS = {'different': 'required', 'main': 'excluded: framing and I/O'}


def assess(folder, host_recorded=False):
    files = read_tree(HERE / 'difference')
    report = json.loads((folder / 'report.json').read_bytes())
    reviewed(files, report['compiler_sha256'], report['requested'])
    require(report['upstream'] == PIN and report['status'] == 'local checks passed', 'stale proof')
    require(report.get('symbols') == SYMBOLS, 'symbol scope')
    builds = report['builds']
    require(len(builds) == 7, 'coverage')
    for action in builds:
        target = f"//adapter/{report['run']}/{action['stage']}/difference:difference"
        argv = invocation(target)
        argv.insert(1, '--ignore_all_rc_files')
        argv.insert(-1, '--override_module=rattle=$TREE/rattle')
        require(action['target'] == target and action['argv'] == argv, 'proof options')
    for action, (name, inputs, goal) in zip(builds[:-1], mutations(files), strict=True):
        log = folder / (name + '.log')
        require(action['stage'] == name and read_tree(folder / name) == inputs and
                action['inputs'] == hashes(inputs) and
                action['log_sha256'] == digest(log), 'wrong mutation')
        category, goals = diagnose('different', action['exit'], log.read_text(errors='replace'))
        require(category == 'obligation' and goal in {g['name'] for g in goals}, 'wrong obligation')
    final = builds[-1]
    image = folder / 'final.bin'
    final_log_path = folder / 'final.log'
    final_log = final_log_path.read_text(errors='replace')
    require(final['stage'] == 'final' and final['exit'] == 0 and final['inputs'] == FILES and
            final['theorem_sha256'] == THEOREM and
            final['log_sha256'] == digest(final_log_path) and
            final['verdict_sha256'] == digest(image) == IMAGE and
            isinstance(final.get('candidate'), str) and len(final['candidate']) == 64 and
            final.get('goals', []) == [], 'wrong final build')
    require(f"Target {final['target']} up-to-date:" in final_log and
            'INFO: Build completed successfully,' in final_log, 'incomplete final log')
    require(hashes(read_tree(folder / 'final')) == FILES, 'different checked target')
    refused = controls(files, image)
    seed = token_bytes(32)
    observed = replay(image, seed)
    with TemporaryDirectory() as tmp:
        other = Path(tmp) / 'substitute'
        other.write_bytes(image.read_bytes() + b'changed')
        other.chmod(0o500)
        replay(other, seed)
        try:
            controls(files, other)
        except ValueError as exc:
            require(str(exc) == 'image drift', 'wrong rejection')
            refused['equal_output'] = 'image drift'
        else:
            raise ValueError('accepted equal-output substitute')
    require(digest(image) == IMAGE, 'image changed during replay')
    facts = dict(build=True, recorded=bool(host_recorded), fresh=True, exact=True, proof=True,
                 coverage=True, no_panic=True, complete_contract=True, domain=True,
                 termination=True, trust=False, review=False)
    return dict(image=IMAGE, compiler=COMPILER, wire=observed, rejected=refused,
                symbols={'different': evaluate(5, facts), 'main': 'excluded: unconfined'},
                promotion='blocked')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('folder', type=Path)
    parser.add_argument('--recorded', action='store_true')
    args = parser.parse_args()
    print(json.dumps(assess(args.folder, host_recorded=args.recorded)))
