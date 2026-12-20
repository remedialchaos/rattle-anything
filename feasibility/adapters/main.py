"""Local source adapters. Only explicitly registered, reviewed code may run."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

# Started with -I -S. Never search the inspected source directory for modules.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from c_leap_port import C_LEAP
from calendar_port import CALENDAR
from go_leap_port import GO_LEAP
from js_leap_port import JS_LEAP
from kit import evaluate
from native import workspace
from demo import save

PORTS = {CALENDAR.key: CALENDAR, JS_LEAP.key: JS_LEAP, GO_LEAP.key: GO_LEAP, C_LEAP.key: C_LEAP}


def parse():
    parser = argparse.ArgumentParser(prog='rattle-anything adapter', allow_abbrev=False)
    commands = parser.add_subparsers(dest='action', required=True)
    for action in ('analyze', 'record', 'qualify'):
        sub = commands.add_parser(action, allow_abbrev=False)
        sub.add_argument('adapter', choices=PORTS)
        sub.add_argument('source', nargs='?', type=Path, default=None)
        sub.add_argument('--json', action='store_true')
        if action != 'analyze':
            sub.add_argument('--work', type=Path, required=True)
        if action == 'qualify':
            sub.add_argument('--tree', type=Path, required=True)
    flags = [s.split('=')[0] for s in sys.argv[1:] if s.startswith('--')]
    if len(flags) != len(set(flags)):
        parser.error('duplicate option')
    args, extra = parser.parse_known_args()
    if args.source is None and len(extra) == 1 and not extra[0].startswith('-'):
        args.source = Path(extra.pop())
    if extra:
        parser.error('unrecognized arguments: ' + ' '.join(extra))
    return args


def main():
    args = parse()
    port = PORTS[args.adapter]
    os.umask(0o077)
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
