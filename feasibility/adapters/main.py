"""Local source adapters. Only explicitly registered, reviewed code may run."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

# Pop launcher-bound CLI path immediately before local imports so no child process inherits it.
_BOUND_CLI = os.environ.pop('RATTLE_ANYTHING_CLI', None)

# Started with -I -S. Never search the inspected source directory for modules.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from c_leap_port import C_LEAP
from calendar_port import CALENDAR
from go_leap_port import GO_LEAP
from js_leap_port import JS_LEAP
from kit import evaluate
from native import workspace
import python_pure
from python_pure_port import evaluate_dynamic, prepare_snapshot
from demo import save

PINNED_PORTS = {CALENDAR.key: CALENDAR, JS_LEAP.key: JS_LEAP, GO_LEAP.key: GO_LEAP, C_LEAP.key: C_LEAP}
ALL_ADAPTERS = (*PINNED_PORTS.keys(), 'python-pure')


def _parse_positive_slice_len(raw: str) -> int:
    try:
        n = int(raw, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError('invalid integer for --max-slice-len') from exc
    if not (1 <= n <= python_pure.MAX_ALLOWED_SLICE_LEN):
        raise argparse.ArgumentTypeError(
            f'--max-slice-len must be in 1..={python_pure.MAX_ALLOWED_SLICE_LEN}'
        )
    return n


def parse():
    parser = argparse.ArgumentParser(prog='rattle-anything adapter', allow_abbrev=False)
    commands = parser.add_subparsers(dest='action', required=True)
    for action in ('analyze', 'record', 'qualify'):
        sub = commands.add_parser(action, allow_abbrev=False)
        sub.add_argument('adapter', choices=ALL_ADAPTERS)
        sub.add_argument('source', nargs='?', type=Path, default=None)
        sub.add_argument('--json', action='store_true')
        sub.add_argument('--unit', default=None)
        sub.add_argument('--sig', default=None)
        sub.add_argument('--max-slice-len', type=_parse_positive_slice_len, default=None)
        if action != 'analyze':
            sub.add_argument('--work', type=Path, required=True)
        if action == 'qualify':
            sub.add_argument('--tree', type=Path, required=True)
            sub.add_argument('--candidate', type=Path, default=None)
            sub.add_argument('--false-contract', type=Path, default=None)
            sub.add_argument('--expected-goal', default=None)
            sub.add_argument('--wrong-port', type=Path, default=None)
    flags = [s.split('=')[0] for s in sys.argv[1:] if s.startswith('--')]
    if len(flags) != len(set(flags)):
        parser.error('duplicate option')
    args, extra = parser.parse_known_args()
    if args.source is None and len(extra) == 1 and not extra[0].startswith('-'):
        args.source = Path(extra.pop())
    if extra:
        parser.error('unrecognized arguments: ' + ' '.join(extra))

    if args.adapter != 'python-pure':
        # Track presence via `is not None` so even default values like --max-slice-len=4098 exit 2.
        for attr, flag in (
            ('unit', '--unit'),
            ('sig', '--sig'),
            ('max_slice_len', '--max-slice-len'),
            ('candidate', '--candidate'),
            ('false_contract', '--false-contract'),
            ('expected_goal', '--expected-goal'),
            ('wrong_port', '--wrong-port'),
        ):
            if getattr(args, attr, None) is not None:
                parser.error(f'{flag} is only supported by python-pure')
    else:
        if args.source is None:
            parser.error('python-pure requires SOURCE')
        if args.unit is None:
            parser.error('python-pure requires --unit FN')
        if args.action == 'qualify':
            if args.candidate is None:
                parser.error('python-pure qualify requires --candidate DIR')
            if args.false_contract is None:
                parser.error('python-pure qualify requires --false-contract FILE')
    return args


def main():
    args = parse()
    os.umask(0o077)
    if args.adapter == 'python-pure':
        report = dict(
            schema='rattle-anything/adapter-v1',
            adapter='python-pure',
            action=args.action,
            status='incomplete',
            scope='exploratory',
            promotion='blocked',
            oracle='none',
            refute='not_run',
            proof='not_run',
            replay='not_run',
        )
        try:
            snapshot = prepare_snapshot(args, _BOUND_CLI)
            report['analysis'] = snapshot['analysis']
            report['cli_sha256'] = snapshot['cli_sha256']
            report['interpreter_path'] = snapshot['analysis']['interpreter_path']
            report['interpreter_sha256'] = snapshot['analysis']['interpreter_sha256']
            report['slice_coverage_max_bytes'] = snapshot['max_slice_len']
            if args.action == 'analyze':
                report['status'] = 'pass'
            else:
                args.directory = args.source.resolve().parent
                if args.action == 'record':
                    args.tree = args.directory
                with workspace(args) as root:
                    report['run'] = uuid4().hex
                    folder = root / ('adapter-' + report['run'])
                    folder.mkdir()
                    path = folder / 'report.json'
                    save(path, report)
                    try:
                        evaluate_dynamic(args, root, folder, report, snapshot)
                    except (OSError, ValueError, subprocess.SubprocessError) as error:
                        report.update(status='blocked', error=str(error))
                    save(path, report)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            report.update(status='blocked', error=str(error))
        if args.json:
            print(json.dumps(report, sort_keys=True))
        else:
            print(f"python-pure {args.action}: {report['status']} (exploratory, promotion blocked)")
            if 'analysis' in report:
                print(report['analysis']['unit'], report['analysis']['signature'], report['analysis']['sha256'])
            if 'run' in report:
                print(
                    'adapter-' + report['run'],
                    'recorded:', report.get('recorded', 0),
                    'refute:', report['refute'],
                    'proof:', report['proof'],
                    'replay:', report['replay'],
                    report.get('observed', ''),
                )
            if 'error' in report:
                print(report['error'], file=sys.stderr)
        return 0 if report['status'] == 'pass' else 1

    port = PINNED_PORTS[args.adapter]
    report = dict(schema='rattle-anything/adapter-v1', adapter=port.key, action=args.action,
                  status='incomplete', scope='exploratory', promotion='blocked',
                  proof='not_run', replay='not_run')
    try:
        if args.source is None:
            if port.default_source is None:
                raise ValueError(f'{port.key} requires an explicit SOURCE path')
            args.source = port.default_source
        report['analysis'] = port.analyze(args.source)
        if args.action == 'analyze':
            report['status'] = 'pass'
        else:
            args.directory = args.source.resolve().parent
            if args.action == 'record':
                args.tree = args.directory
            with workspace(args) as root:
                report['run'] = uuid4().hex
                folder = root / ('adapter-' + report['run'])
                folder.mkdir()
                path = folder / 'report.json'
                save(path, report)
                try:
                    evaluate(port, args, root, folder, report)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    report.update(status='blocked', error=str(error))
                save(path, report)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        report.update(status='blocked', error=str(error))
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(f"{port.key} {args.action}: {report['status']} (exploratory, promotion blocked)")
        if 'analysis' in report:
            print(report['analysis']['unit'], report['analysis']['signature'], report['analysis']['sha256'])
        if 'run' in report:
            print('adapter-' + report['run'], 'recorded:', report.get('recorded', 0),
                  'proof:', report['proof'], 'replay:', report['replay'], report.get('observed', ''))
        if 'error' in report:
            print(report['error'], file=sys.stderr)
    return 0 if report['status'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
