"""Read-only syntax hints, never a build graph, trust decision or proof verdict."""
import ast
import re
import shlex


_RULES = {'rattle_library', 'rattle_binary', 'rattle_test'}
_SKIP = re.compile(r'--(?:[\w@./:+-]*[:/])?(?:skip[-_]proofs?|no[-_]?proofs?|code[-_]only|unproved)\b')


def _literal(node):
    if isinstance(node, ast.Constant) and type(node.value) in (str, bool):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)) and all(
            isinstance(v, ast.Constant) and isinstance(v.value, str) for v in node.elts):
        return [v.value for v in node.elts]
    return None


def _build(path, text, targets, findings):
    module = path.split('/')[-1] == 'MODULE.bazel'
    try:
        statements = ast.parse(text).body
    except (SyntaxError, ValueError, RecursionError):
        findings['unknowns'].append(f'{path}: unsupported build syntax')
        return
    for stmt in statements:
        at = f'{path}:{stmt.lineno}'
        call = stmt.value if isinstance(stmt, ast.Expr) else None
        if isinstance(call, ast.Constant) and isinstance(call.value, str):
            continue
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
            findings['unknowns'].append(f'{at}: unsupported build statement')
            continue
        rule = call.func.id
        if rule in ('load', 'package', 'module'):
            continue
        if rule not in ({'bazel_dep'} if module else _RULES):
            findings['unknowns'].append(f'{at}: unsupported {rule}')
            continue
        attrs = {kw.arg: _literal(kw.value) for kw in call.keywords if kw.arg}
        if call.args or len(attrs) != len(call.keywords):
            findings['unknowns'].append(f'{at}: positional, duplicate or expanded arguments')
        for key, value in attrs.items():
            if value is None:
                findings['unknowns'].append(f'{at}: dynamic {key}')
        name = attrs.get('name')
        if not isinstance(name, str) or not name:
            findings['unknowns'].append(f'{at}: missing literal name')
            name = None
        if module:
            if name:
                findings['external_dependencies'].append(name)
            continue
        targets.append(dict(path=path, line=stmt.lineno, rule=rule, name=name, attributes=attrs))
        scope = f'{path}:{name}' if name else at
        if attrs.get('proved') is False:
            findings['proof_gaps'].append(f'{scope}: proved=False')
        elif attrs.get('proved') is not True:
            findings['unknowns'].append(f'{scope}: proof setting unknown')
        for key, value in attrs.items():
            for item in value if isinstance(value, list) else [value]:
                if not item:
                    continue
                if key in ('deps', 'rust_deps', 'cc_deps', 'test_deps') and str(item).startswith('@'):
                    findings['external_dependencies'].append(item)
                if key in ('unproved', 'unproved_tests', 'skip_proofs', 'skip_proof', 'code_only') or (
                        'flag' in key and _SKIP.match(str(item))):
                    findings['proof_gaps'].append(f'{scope}: {key}={item}')
                if 'axiom' in key or 'foreign' in key or key in ('rust_deps', 'cc_deps'):
                    findings['assumptions'].append(f'{scope}: {key}={item}')


# Mask rather than delete to preserve line numbers and token boundaries.
_RT = re.compile(r'//[^\n]*|/\*|\b(?:b?r)(#*)"|"|\'(?:\\.|[^\'\\\n])\'')
_ANTT = re.compile(r'--[^\n]*|\{-|"')
_STRING_END = re.compile(r'\\[\s\S]|"')


def _mask(text, antt):
    lexer = _ANTT if antt else _RT
    start, stop = ('{-', '-}') if antt else ('/*', '*/')
    delimiters = re.compile(re.escape(start) + '|' + re.escape(stop))
    parts = []
    pos = 0
    while token := lexer.search(text, pos):
        parts.append(text[pos:token.start()])
        pos = token.end()
        if token[0] == start:
            depth = 1
            for match in delimiters.finditer(text, pos):
                depth += 1 if match[0] == start else -1
                if not depth:
                    pos = match.end()
                    break
            else:
                raise ValueError('unterminated comment')
        elif token[0] == '"':
            for match in _STRING_END.finditer(text, pos):
                if match[0] == '"':
                    pos = match.end()
                    break
            else:
                raise ValueError('unterminated string')
        elif not antt and token[1] is not None:
            end = '"' + token[1]
            pos = text.index(end, pos) + len(end)
        parts.append(re.sub(r'[^\n]', ' ', text[token.start():pos]))
    return ''.join(parts) + text[pos:]


def _missing_ensures(clean):
    # A requires block may precede the postcondition. Skip balanced braces
    # there, but don't count mentions of ensures inside the function body.
    for fn in re.finditer(r'\bfn\s+(\w+)[^;{]*', clean):
        header = fn[0]
        pos = fn.end()
        while re.search(r'\brequires(?:\s+[\w-]+)?\s*$', header) and clean.startswith('{', pos):
            depth = 0
            for match in re.compile('[{}]').finditer(clean, pos):
                depth += 1 if match[0] == '{' else -1
                if not depth:
                    pos = match.end()
                    break
            else:
                raise ValueError('unterminated requires')
            clause = re.compile(r'\s*(?:requires|ensures)(?:\s+[\w-]+)?\s*').match(clean, pos)
            if not clause:
                break
            header, pos = clause[0], clause.end()
        if not (re.search(r'\bensures(?:\s+[\w-]+)?\s*$', header) and clean.startswith('{', pos)):
            yield fn[1]


def _source(path, text, findings):
    antt = path.endswith('.antt')
    clean = _mask(text, antt)
    for number, line in enumerate(clean.splitlines(), 1):
        line = ' '.join(line.split())
        at = f'{path}:{number}'
        if re.match(r'(?:pub )?(?:from|use|import) ', line):
            findings['imports'].append(f'{at}: {line}')
        if antt:
            public = re.finditer(r'^(?:\w+ )*?pub (?:(?:from|use|import) .+|[^ :{]+)', line)
            assumption = re.search(r'\b(?:axiom|postulate|foreign)\b', line)
            gap = re.search(r'\?|\b(?:sorry|admit)\b', line)
        else:
            public = re.finditer(r'\bpub (?:unsafe |async |extern )*'
                                 r'(?:fn|struct|enum|trait|type|const|static|mod|use) \w+', line)
            assumption = re.search(r'\b(?:extern|foreign|axiom)\b', line)
            gap = re.search(r'#\[\s*(?:unproved|skip_proof|unconfined)\s*\]', line)
        for api in public:
            findings['public_apis'].append(f'{at}: {api[0]}')
        if assumption:
            findings['assumptions'].append(f'{at}: {line}')
        if gap:
            findings['proof_gaps'].append(f'{at}: {gap[0]}')
    if not antt:
        for name in _missing_ensures(clean):
            findings['proof_gaps'].append(f'{path}:{name}: no visible ensures')


def inventory(files: dict[str, bytes]) -> dict:
    """Collect direct declarations from a relative POSIX snapshot without resolving paths."""
    targets = []
    findings = {key: [] for key in ('assumptions', 'external_dependencies', 'proof_gaps',
                                    'imports', 'public_apis', 'unknowns')}
    for path, data in sorted(files.items()):
        name = path.split('/')[-1]
        build = name in ('BUILD', 'BUILD.bazel', 'MODULE.bazel')
        if not build and not name.endswith(('.rt', '.rs', '.antt', '.bazelrc')):
            continue
        try:
            text = data.decode('utf-8').replace('\r\n', '\n').replace('\r', '\n')
            if build:
                _build(path, text, targets, findings)
            elif name.endswith('.bazelrc'):
                for n, line in enumerate(text.splitlines(), 1):
                    for arg in shlex.split(line, comments=True):
                        if _SKIP.match(arg):
                            findings['proof_gaps'].append(f'{path}:{n}: {arg}')
            else:
                _source(path, text, findings)
        except (UnicodeError, ValueError):
            findings['unknowns'].append(f'{path}: invalid encoding or unterminated syntax')
    if not targets:
        findings['unknowns'].append('No direct Rattle targets found')
    return {
        'targets': targets,
        **{key: sorted(values) for key, values in findings.items()},
        'limitations': [
            'Direct BUILD or BUILD.bazel calls only. No macro expansion, defaults, configuration or dependency resolution.',
            'Line-based source hints may miss multiline declarations, generated code and indirect imports.',
            'No reachability or proof checks. Missing ensures or unconfined is a review hint, not a failed proof.',
        ],
    }
