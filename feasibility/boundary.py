"""Run a controlled Rust process, patch and evidence experiment, not a verifier."""
from hashlib import sha256
from pathlib import Path
from statistics import median
from subprocess import run, TimeoutExpired
from tempfile import TemporaryDirectory
from time import monotonic_ns

HERE = Path(__file__).resolve().parent
CORPUS = bytes(range(256))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def refuse(reason, operation):
    try:
        operation()
    except ValueError as e:
        if str(e) == reason:
            return
        raise
    raise RuntimeError('accepted: ' + reason)


def digest(data):
    return sha256(data).digest()


def patch(root, proposed, original):
    # Only one exact editable body. No patch files, paths or source compiled here.
    require(list(proposed) == ['src/main.rt'], 'scope')
    path = root / 'src/main.rt'
    require(path.resolve(strict=True) == path and path.stat().st_nlink == 1, 'link')
    marker = '    if x > 100 { 100 } else { x }'
    before, separator, after = original.partition(marker)
    require(separator and original == path.read_text(), 'stale')
    candidate = proposed['src/main.rt']
    require(candidate.startswith(before) and candidate.endswith(after), 'protected')
    body = candidate[len(before):-len(after)]
    require(body in (marker, '    if x <= 100 { x } else { 100 }'), 'body')
    return candidate


def check_scope(tmp):
    source = (HERE / 'rattle/main.rt').read_text()
    staged = tmp / 'src/main.rt'
    staged.parent.mkdir()
    staged.write_text(source)
    def propose(text):
        return patch(tmp, {'src/main.rt': text}, source)
    equivalent = source.replace('if x > 100 { 100 } else { x }', 'if x <= 100 { x } else { 100 }')
    require(propose(equivalent) == equivalent != source, 'valid body edit failed')
    for path in ['../reference.rs', 'specs/Lib.antt', 'BUILD.bazel', 'policy', '/reference']:
        refuse('scope', lambda: patch(tmp, {path: source}, source))
    refuse('protected', lambda: propose(source.replace('specs.percent x', 'result')))
    refuse('protected', lambda: propose(source.replace('clamp_percent(x)', 'other(x)')))
    refuse('body', lambda: propose(source.replace('if x > 100', 'if x > 99')))
    staged.write_text(equivalent)
    refuse('stale', lambda: propose(source))
    staged.unlink()
    staged.symlink_to(HERE / 'rattle/main.rt')
    refuse('link', lambda: propose(source))
    print('PASS editable body only, baseline/spec/build/policy, paths, inline drift, driver, stale input, link')


def main(tmp):
    check_scope(tmp)
    for name in ('reference', 'boundary'):
        run(['rustc', '--edition=2024', '-Dwarnings', '-O', HERE / (name + '.rs'),
             '-o', tmp / name], check=True, timeout=60)
    program = tmp / 'boundary'
    model = (HERE / 'rattle/percent.antt').read_bytes()
    expected = run([tmp / 'reference'], cwd=tmp, env={}, check=True, capture_output=True).stdout
    # In-memory trusted values, never loaded from the simulated agent's cache.
    approved = (digest(model), digest(program.read_bytes()), digest(CORPUS), digest(expected))

    def call(op, data=b'', status=0, err=b'', timeout=3):
        p = run([program, op], cwd=tmp, env={}, input=data, capture_output=True, timeout=timeout)
        require((p.returncode, p.stderr) == (status, err), 'exit or stderr drift')
        return p.stdout

    def replay(spec, inputs, claimed):
        key = (digest(spec), digest(program.read_bytes()), digest(inputs), digest(claimed))
        require(key == approved, 'stale evidence')
        require(call('batch', inputs) == claimed, 'fresh replay failed')

    replay(model, CORPUS, expected)
    refuse('stale evidence', lambda: replay(model.replace(b'min n 100', b'min n 99'), CORPUS, expected))
    refuse('stale evidence', lambda: replay(model, CORPUS[:-1], expected))
    fake = expected.replace(b'100,100\n', b'100,99\n')
    (tmp / 'untrusted.record').write_bytes(fake)
    (tmp / 'untrusted.digest').write_bytes(digest(fake))
    refuse('stale evidence', lambda: replay(model, CORPUS, (tmp / 'untrusted.record').read_bytes()))
    # A distinct binary can emit all the right answers and still be unauthorized.
    saved = tmp / 'saved'
    program.rename(saved)
    program.symlink_to(tmp / 'reference')
    require(call('batch', CORPUS) == expected, 'twin output mismatch')
    refuse('stale evidence', lambda: replay(model, CORPUS, expected))
    program.unlink()
    saved.rename(program)
    replay(model, CORPUS, expected)
    print('PASS altered spec, missing case, forged observation and equal-output binary swap rejected')

    call('invalid', status=64, err=b'unknown operation\n')
    try:
        call('wait', timeout=0.1)
    except TimeoutExpired:
        pass
    else:
        raise RuntimeError('timeout not enforced')
    call('write', b'candidate\n')
    require(call('read') == b'candidate\n', 'state did not survive restart')
    (tmp / 'state').write_bytes(b'v2:incompatible\n')
    call('read', status=65)
    call('write', b'restored\n')
    require(call('read') == b'restored\n', 'state recovery failed')
    print('PASS args, file round trip across processes, incompatible state, error channel and timeout')

    timings = {1: [], 256: []}
    for trial in range(12):
        for size in ((1, 256) if trial % 2 else (256, 1)):
            start = monotonic_ns()
            output = call('batch', CORPUS[:size])
            elapsed = (monotonic_ns() - start) / 1e6
            require(output == (expected if size == 256 else b'0,0\n'), 'timing output changed')
            timings[size].append(elapsed)
    for size, samples in timings.items():
        print(f'Rust only, {size} rows/process, median {median(samples):.3f} ms, '
              f'12 elapsed ms: {", ".join(f"{v:.3f}" for v in samples)}')


if __name__ == '__main__':
    with TemporaryDirectory() as folder:
        main(Path(folder).resolve())
