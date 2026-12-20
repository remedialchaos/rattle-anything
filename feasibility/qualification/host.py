"""Build M11 in a disposable host copy, without changing the M8 research pin."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from checks import digest, require
from record import IMAGE
from workload import ROOT, ORACLE, exact, invoke, local

M8 = 'cd169311310201397157ae919a628993435b3b458743387f85b56c2decf01ee8'


def build(source, target, pin, disable=False):
    driver = source / 'src/analysis/difference.rs'
    original = (ROOT / 'src/analysis/difference.rs').read_text()
    require(original.count(M8) == 1, 'unexpected M8 pin')
    text = original.replace(M8, pin)
    if disable:
        marker = 'let reference = || {'
        require(text.count(marker) == 1, 'reference hook drift')
        start = text.index(marker)
        end = text.index('if self == Self::Rust', start)
        text = text[:start] + 'let reference = || -> Vec<bool> { panic!("disabled reference") };\n        ' + text[end:]
    driver.write_text(text)
    subprocess.run(['cargo', 'build', '--offline', '--locked', '--release', '--features', 'research',
                    '--target-dir', target], cwd=source, check=True, timeout=1200)
    return target / 'release/rattle-anything'


def bundle(cli, worker, folder):
    folder.mkdir()
    copied = Path(shutil.copy(cli, folder))
    shutil.copy(worker, folder / 'rattle-difference')
    return copied


def run(reference, worker, folder):
    require(digest(worker.read_bytes()) == IMAGE, 'unapproved worker')
    folder.mkdir(mode=0o700)
    source = folder / 'source'
    shutil.copytree(ROOT / 'src', source / 'src')
    contract = Path('feasibility/rattle/interfaces.json')
    (source / contract.parent).mkdir(parents=True)
    shutil.copy(ROOT / contract, source / contract)
    for f in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy(ROOT / f, source)
    target = folder / 'target'
    cli = bundle(build(source, target, IMAGE), worker, folder / 'candidate')
    subprocess.run([sys.executable, '-B', ROOT / 'tests/check-self.py', reference, cli],
                   check=True, timeout=240)
    local(reference, cli)
    disabled = bundle(build(source, target, IMAGE, True), worker, folder / 'disabled')
    with tempfile.TemporaryDirectory() as tmp:
        root = shutil.copytree(ORACLE['FIXTURE'], Path(tmp) / 'branches')
        snapshot = Path(tmp) / 'old.json'
        base = exact(invoke(reference, root, None, None, 15)[0])
        snapshot.write_text(json.dumps(base))
        expected = invoke(reference, root, snapshot, None, 15)[0]
        exact(expected)
        require(invoke(disabled, root, snapshot, 'rattle', 15)[0] == expected, 'requires Rust')
        status, out, err = invoke(disabled, root, snapshot, 'rust', 15)[0]
        require(status and not out and b'disabled reference' in err, 'ineffective control')
        # This test-only worker has its own compiled-in pin. It cannot be used by the candidate.
        fault = folder / 'fault-worker'
        subprocess.run(['rustc', '--edition=2024', '-', '-o', fault], check=True, input=b'''
use std::io::Read;
fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    if data.first() == Some(&b'!') { std::thread::sleep(std::time::Duration::from_secs(30)); }
    println!("invalid");
}
''')
        broken = bundle(build(source, target, digest(fault.read_bytes())), fault, folder / 'fault')
        status, out, err = invoke(broken, root, snapshot, 'rattle', 15)[0]
        require(status == 1 and not out and b'invalid comparator response' in err, 'malformed worker')
        for unit in base['units'].values():
            unit['digest'] = '!' * 64
        snapshot.write_text(json.dumps(base))
        try:
            invoke(broken, root, snapshot, 'rattle', 1)
        except subprocess.TimeoutExpired:
            pass
        else:
            raise ValueError('timeout control not reached')
        expected = invoke(reference, root, snapshot, None, 15)[0]
        exact(expected)
        require(invoke(broken, root, snapshot, 'rust', 15)[0] == expected, 'failed recovery')
    print('PASS disabled reference, malformed worker, timeout and recovery')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for name in ('reference', 'worker', 'folder'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    run(args.reference.resolve(strict=True), args.worker.resolve(strict=True), args.folder.resolve())
