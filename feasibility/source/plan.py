"""Lexical inventory for two known files, not a Rust resolver."""
from hashlib import sha256
from pathlib import Path
import re
import tomllib

REVIEWED_SLICE = '81bf92ae6d3c9968f69ccffb7047d45fd1f5dced36f610e11a1eb44d19534b7a'
FN = re.compile(r'^(?:pub(?:\(crate\))? )?fn (\w+)\b[^{]*\{.*?^\}', re.M | re.S)
CALL = re.compile(r'(?<![.:\w])((?:\w+::)*\w+)\s*\(')
CATALOG = {
    'supported': (r'^pub\(crate\) fn presence_only', 'isolated replay only', 'repeat exact slice check'),
    'blocked': (r'Command::|TcpListener|\bunsafe\b|\basync fn', 'keep shell in Rust', 'qualify isolated I/O route'),
    'needs rewrite': (r'\bas u\d+\b|\.unwrap\(\)', 'use checked conversion/error', 'exercise bounds and failures'),
    'unknown': (r'#\[cfg|\bdyn |\w+!\(', 'resolve configuration/dispatch', 'review expansion and targets'),
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def closure(graph, unit):
    seen, pending = set(), [unit]
    while pending:
        node = pending.pop()
        if node not in seen:
            seen.add(node)
            pending.extend(graph[node])
    return seen


def invalidate(graph, changed, unknown):
    if unknown:
        return set(graph)  # plus the whole snapshot, never cache outside this slice
    return {u for u in graph if changed in closure(graph, u)}


def order(graph, tested):
    reach = {u: closure(graph, u) for u in graph}
    groups = {tuple(sorted(v for v in reach[u] if u in reach[v])) for u in graph}
    # Strict dependencies have smaller transitive closures. Prefer exercised ties.
    return sorted(groups, key=lambda g: (g[0] not in reach.get(tested, ()), len(reach[g[0]]), g))


def inventory(files, package):
    bodies, locations, flags = {}, {}, set()
    for module, text in files.items():
        for m in FN.finditer(text):
            key = f'{package}::{module}::{m[1]}'
            if key in bodies:
                flags.add('duplicate/cfg')
                key += f'@{m.start()}'  # diagnostic only, never a reusable key
            bodies[key] = m[0]
            locations[key] = (module, text.count('\n', 0, m.start()) + 1)
        for token, label in [(r'\w+!\(', 'macro'), (r'\bdyn ', 'dispatch'),
                             (r'#\[cfg', 'cfg'), (r'\.\w+\(', 'method')]:
            if re.search(token, text):
                flags.add(label)
    graph = {k: set() for k in bodies}
    for key, body in bodies.items():
        module = locations[key][0]
        for name in CALL.findall(body.partition('{')[2]):
            target = package + '::' + (name if '::' in name else module + '::' + name)
            if target in graph:
                graph[key].add(target)
            else:
                flags.add('unresolved')
    return graph, flags, bodies, locations


def controls():
    files = {'core': 'fn shared() {\n}\nfn x() { y();\n}\nfn y() { x();\n}',
             'api': 'fn a() { core::shared();\n}\nfn b() { core::shared();\n}'}
    graph, flags, *_ = inventory(files, 'p')
    changed = 'p::core::shared'
    check(invalidate(graph, changed, flags) == {changed, 'p::api::a', 'p::api::b'}, 'caller closure')
    check(('p::core::x', 'p::core::y') in order(graph, ''), 'split cycle')
    for api, risk in [('macro_rules! invoke { () => { core::shared() } }\n'
                       'fn caller() { invoke!();\n}', 'macro'),
                      ('trait T { fn run(&self); }\nstruct S;\n'
                       'impl T for S { fn run(&self) { core::shared(); } }\n'
                       'fn caller(f: &dyn T) { f.run();\n}', 'dispatch')]:
        hidden = dict(files, api=api)
        g, risks, *_ = inventory(hidden, 'p')
        hidden['core'] = hidden['core'].replace('shared() {', 'shared() { let _ = 1;')
        after, _, bodies, _ = inventory(hidden, 'p')
        check('let _' in bodies[changed] and g == after and risk in risks, risk)
        check(not g['p::api::caller'] and invalidate(g, changed, risks) == set(g), risk)


def analyze(root):
    controls()
    paths = ['Cargo.toml', 'Cargo.lock', 'src/lib.rs', 'src/http.rs', 'src/app_shadow.rs']
    snapshot = {p: (root / p).read_text(encoding='utf-8') for p in paths}
    manifest = tomllib.loads(snapshot['Cargo.toml'])
    package = manifest['package']['name']
    check(package == 'rust-anything', 'unexpected package')
    files = {m: snapshot[f'src/{m}.rs'].split('#[cfg(test)]\nmod tests')[0]
             for m in ('http', 'app_shadow')}
    for m in files:
        check(f'pub mod {m};' in snapshot['src/lib.rs'], 'module drift')
    graph, flags, bodies, loc = inventory(files, package)
    leaf = package + '::http::presence_only'
    const, = [line for line in files['http'].splitlines() if line.startswith('const PRESENCE_HEADERS:')]
    reviewed = const + '\n' + bodies[leaf]
    check(sha256(reviewed.encode()).hexdigest() == REVIEWED_SLICE, 'review source drift before replay')
    shared = package + '::http::PRESENCE_HEADERS'
    graph[shared] = set()
    for key, body in bodies.items():
        if 'PRESENCE_HEADERS' in body:
            graph[key].add(shared)
    check(leaf in graph[package + '::app_shadow::compare'], 'lost real edge')
    check(package + '::app_shadow::shadow' in invalidate(graph, shared, False), 'lost transitive caller')
    flags.add('partial inventory')
    print('slice revision', sha256(repr(snapshot).encode()).hexdigest(),
          'features unresolved, declarations', sha256(repr(manifest.get('features', {})).encode()).hexdigest())
    print('manifest dependencies:', *sorted(manifest['dependencies']))
    print('catalog v1, rust-version minimum', manifest['package']['rust-version'])
    for m, text in files.items():
        for status, (pattern, alternative, probe) in CATALOG.items():
            for n, line in enumerate(text.splitlines(), 1):
                if re.search(pattern, line):
                    print(f'{m}.rs:{n}', status, line.strip()[:75], '/', alternative, '/', probe)
                    break
    print('proof investigation order: exact small pure slice first, dependencies before callers, remainder unassessed; not clearance')
    print("blocked export: app_shadow::shadow (network proxy), keep original")
    loc[shared] = ("http", files["http"].splitlines().index(const) + 1)
    plan = order(graph, leaf)
    for i, group in enumerate(plan, 1):
        for key in group:
            signature = ' '.join(bodies.get(key, 'const PRESENCE_HEADERS').partition('{')[0].split())
            print(i, key, loc[key][1],
                  signature, '->', ', '.join(sorted(graph[key])) or '?')
    print('invalidate entire package, all potential callers and dependency/build snapshot:',
          len(invalidate(graph, shared, flags)), 'observed units;', *sorted(flags))
    print('process switch ranking: empty (no qualified route, frequency or boundary cost)')
    return reviewed


if __name__ == '__main__':
    import sys
    analyze(Path(sys.argv[1]))
