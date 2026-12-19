"""Deliberately separate rejected inputs, failed theorems and replay failures."""
from contextlib import contextmanager
from hashlib import sha256

from build_gate import require
from replay import check_output, compare


@contextmanager
def rejected(results, name, reason):
    try:
        yield
    except ValueError as err:
        require(str(err).startswith(reason), f'{name}: wrong rejection: {err}')
        results[name] = str(err)
    else:
        raise ValueError(f'{name}: unexpected acceptance')


def check_controls(proof, image):
    folder = proof.folder
    unit = proof.unit
    results = proof.facts['controls'] = {}

    def original(key):
        return proof.approved[f'{proof.crate}/{key}'].decode()

    def policy(name, files):
        with proof.change(files), rejected(results, name, 'unapproved project'):
            proof.check()

    def fails(name, files, goal):
        with proof.change(files) as inputs:
            proof.build(name, changed=inputs, reject=goal)
        results[name] = f'failed proof: {goal}'

    src = 'src/main.rt'
    code = original(src)
    rule = 'BUILD.bazel'
    policy('proof-skipped', {rule: original(rule).replace('proved = True', 'proved = False')})
    policy('omitted-function', {src: code[code.index('#[unconfined]'):]})
    function, driver = code.split('#[unconfined]')
    twin = function.replace(unit, 'twin')
    policy('redirected-driver', {src: function + twin + '#[unconfined]' + driver.replace(unit, 'twin')})
    # Substitute the Rust reference itself: correct output, wrong executable.
    with rejected(results, 'wrong-binary', 'candidate differs from verdict'):
        compare(unit, folder, folder / 'reference', sha256(image).hexdigest())

    if unit == 'clamp_percent':
        rows = b''.join(f'{i},{min(i, 100)}\n'.encode() for i in range(256))
        for name, data, reason in (
            ('missing-row', rows.removesuffix(b'255,100\n'), 'row 255:'),
            ('duplicate-row', rows.replace(b'100,100\n', b'100,100\n'*2), 'row 101:'),
            ('wrong-row', rows.replace(b'100,100\n', b'100,99\n'), 'input 100, expected 100, got 99'),
        ):
            with rejected(results, name, reason):
                check_output('percent', rows, data)
        wrong = {src: code.replace('if x > 100 { 100 }', 'if x > 99 { 99 }')}
        model = 'specs/Lib.antt'
        drift = {model: original(model).replace('100', '99')}
        policy('import-drift', drift)
        fails('wrong-cap', wrong, 'returns')
        fails('wrong-model', drift, 'returns')
        # Deliberate diagnostic exception: a checked but unapproved contract.
        with proof.change(wrong | drift) as inputs:
            with rejected(results, 'changed-contract', 'unapproved project'):
                proof.check()
            alternate = proof.build('both-99', changed=inputs)
            program = folder / 'diagnostic-99'
            program.write_bytes(alternate)
            program.chmod(0o500)
            with rejected(results, 'proved-wrong-policy', 'input 100, expected 100, got 99'):
                compare(unit, folder, program, sha256(alternate).hexdigest())
    else:
        inv = 'proofs/Invariants.antt'
        text = original(inv)
        conservation = '(now.count + nonzeros now.bytes.now ≡ nonzeros now.args.bytes.now)\n      × '
        policy('partial-bounds', {src: code.replace('result ≡ specs.nonzeros bytes.now',
                                                    'result ≤ length bytes.now')})
        for n in (4097, 4098):
            label = f'length {n}'
            with rejected(results, label, f'{label}: expected'):
                check_output(label, f'{n}\n'.encode(), b'0\n')
        fails('no-conservation', {inv: text.replace(conservation, '')}, 'returns')
        fails('constant-measure', {inv: text.replace('λ now. length now.bytes;', 'λ now. 0;')},
              'loop-bytes-smaller')
        faulty = code.replace('    let mut count:', '    if bytes.len() > 4096 { return 0; }\n    let mut count:')
        fails('threshold', {src: faulty}, 'returns-then-len-gt4096')
