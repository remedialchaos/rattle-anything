"""Generalized pure Python source adapter (`python-pure`) analyzer and isolated wire-v1 runner.

Only pure stdlib imports are used here so this module can also serve directly as the
`-I -S -B` isolated child for both supervised AST analysis and wire-v1 observation,
guaranteeing identical decoding, AST checking, annotation stripping, and compilation.
"""

import ast
import copy
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import stat
import struct
import subprocess
import sys
from time import monotonic
import tokenize
import warnings

MAX_SOURCE_BYTES = 65_536
MAX_EDIT_BYTES = 65_536
MAX_GEN_FILE_BYTES = 262_144
MAX_SMALL_JSON_BYTES = 262_144
MAX_EMIT_JSON_BYTES = 2 * 1024 * 1024
MAX_CORPUS_JSON_BYTES = 34 * 1024 * 1024
MAX_STREAM_BYTES = 16 * 1024 * 1024
MAX_STDERR_BYTES = 262_144

MAX_ARITY = 8
MAX_AST_DEPTH = 64
MAX_AST_NODES = 1024
MAX_BODY_LITERALS = 64
DEFAULT_MAX_SLICE_LEN = 4098
MAX_ALLOWED_SLICE_LEN = 65536
MAX_BYTE_ARRAY_LEN = 4096
MAX_RECORD_WIDTH = 131_072

RLIMIT_AS_BYTES = 256 * 1024 * 1024
RLIMIT_CPU_SECS = 5

ALLOWED_BUILTINS = frozenset({'abs', 'bool', 'bytes', 'int', 'len', 'max', 'min', 'range'})
ALLOWED_CALLS = frozenset({'abs', 'len', 'max', 'min', 'range'})
SAFE_BUILTINS = {
    'abs': abs,
    'len': len,
    'max': max,
    'min': min,
    'range': range,
}

RUST_KEYWORDS = frozenset({
    'as', 'async', 'await', 'break', 'const', 'continue', 'crate', 'dyn', 'else', 'enum',
    'extern', 'false', 'fn', 'for', 'if', 'impl', 'in', 'let', 'loop', 'match', 'mod', 'move',
    'mut', 'pub', 'ref', 'return', 'self', 'Self', 'static', 'struct', 'super', 'trait', 'true',
    'type', 'unsafe', 'use', 'where', 'while', 'abstract', 'become', 'box', 'do', 'final',
    'macro', 'override', 'priv', 'try', 'typeof', 'unsized', 'virtual', 'yield', 'gen',
})

RESERVED_PARAM_NAMES = frozenset({
    'data', 'open', 'record', 'module', 'elim', 'deriving', 'specs', 'types', 'result',
    'package', 'axiom', 'abbrev', 'unfold', 'unfolding', 'unfoldable', 'ruleset', 'mutual',
    'infix', 'infixl', 'infixr', 'Type', 'coe', 'fcoe', 'tcoe', 'com', 'hcom', 'contracts',
    'tt', 'length', 'max', 'min', 'pos', 'neg', 'true', 'false', 'Ok', 'Err', 'Some', 'None',
})

SUPPORTED_SCALARS = ('bool', 'u8', 'u16', 'u32', 'u64', 'i8', 'i16', 'i32', 'i64')
SUPPORTED_INT_SCALARS = frozenset(SUPPORTED_SCALARS) - {'bool'}

SCALAR_BOUNDS = {
    'u8': (0, 255),
    'u16': (0, 65535),
    'u32': (0, (1 << 32) - 1),
    'u64': (0, (1 << 64) - 1),
    'i8': (-128, 127),
    'i16': (-32768, 32767),
    'i32': (-(1 << 31), (1 << 31) - 1),
    'i64': (-(1 << 63), (1 << 63) - 1),
}

SCALAR_STRUCT = {
    'u8': '<B',
    'u16': '<H',
    'u32': '<I',
    'u64': '<Q',
    'i8': '<b',
    'i16': '<h',
    'i32': '<i',
    'i64': '<q',
}

SCALAR_WIDTH = {
    'bool': 1,
    'u8': 1,
    'i8': 1,
    'u16': 2,
    'i16': 2,
    'u32': 4,
    'i32': 4,
    'u64': 8,
    'i64': 8,
}

_IDENT_RE = re.compile(r'^[a-z][a-z0-9_]{0,63}$')
_COOKIE_RE = re.compile(r'coding[:=]\s*[-\w.]+')

_ALLOWED_BINOPS = (
    ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod,
    ast.BitAnd, ast.BitOr, ast.BitXor, ast.LShift, ast.RShift,
)
_ORDER_CMPOPS = (ast.Lt, ast.LtE, ast.Gt, ast.GtE)
_EQ_CMPOPS = (ast.Eq, ast.NotEq)

_SIBLING_ALLOWED_NODES = (
    ast.FunctionDef, ast.arguments, ast.arg,
    ast.Expr, ast.Assign, ast.AnnAssign, ast.AugAssign,
    ast.If, ast.While, ast.For, ast.Break, ast.Continue, ast.Pass, ast.Return,
    ast.Constant, ast.Name, ast.Load, ast.Store,
    ast.UnaryOp, ast.UAdd, ast.USub, ast.Invert, ast.Not,
    ast.BinOp, ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod,
    ast.BitAnd, ast.BitOr, ast.BitXor, ast.LShift, ast.RShift,
    ast.BoolOp, ast.And, ast.Or,
    ast.Compare, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Eq, ast.NotEq,
    ast.IfExp, ast.Subscript, ast.Call,
)


def canonical_encode(obj) -> bytes:
    """Match feasibility/rattle/exchange.py:encode byte-for-byte."""
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode('utf-8')


def _read_fd_bounded(fd: int, limit: int, label: str, *, require_nlink_one: bool) -> bytes:
    st1 = os.fstat(fd)
    if not stat.S_ISREG(st1.st_mode):
        raise ValueError(f'{label} must be a regular file')
    if require_nlink_one and st1.st_nlink != 1:
        raise ValueError(f'{label} must not be hardlinked (nlink={st1.st_nlink})')
    if st1.st_size <= 0:
        raise ValueError(f'{label} is empty')
    if st1.st_size > limit:
        raise ValueError(f'{label} exceeds {limit} byte limit ({st1.st_size} B)')
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError(f'{label} grew past {limit} byte limit during read')
        chunks.append(chunk)
    buf = b''.join(chunks)
    if len(buf) != st1.st_size:
        raise ValueError(f'{label} size changed during read')
    st2 = os.fstat(fd)
    if (st1.st_dev, st1.st_ino, st1.st_size, st1.st_mtime_ns) != (
        st2.st_dev, st2.st_ino, st2.st_size, st2.st_mtime_ns
    ):
        raise ValueError(f'{label} changed during read')
    return buf


def read_regular_bounded(path: Path, limit: int, label: str = 'file') -> bytes:
    if not isinstance(path, Path) or not str(path):
        raise ValueError(f'missing {label} path')
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ValueError(f'cannot open {label} {path}: {exc}') from exc
    try:
        return _read_fd_bounded(fd, limit, label, require_nlink_one=True)
    finally:
        os.close(fd)


def read_dir_bounded(root: Path, allowed_limits: dict[str, int], label: str = 'directory') -> dict[str, bytes]:
    if not isinstance(root, Path) or not str(root):
        raise ValueError(f'missing {label} path')
    allowed_dirs: set[str] = {''}
    for rel in allowed_limits:
        parts = rel.split('/')
        for i in range(1, len(parts)):
            allowed_dirs.add('/'.join(parts[:i]))

    files: dict[str, bytes] = {}
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK

    def walk(dir_fd: int, prefix: str) -> None:
        st_dir = os.fstat(dir_fd)
        if not stat.S_ISDIR(st_dir.st_mode):
            raise ValueError(f'{label} is not a directory')
        entries = sorted(os.listdir(dir_fd))
        for name in entries:
            if name in ('.', '..') or '/' in name or '\0' in name:
                raise ValueError(f'invalid entry name in {label}: {name!r}')
            rel = f'{prefix}/{name}' if prefix else name
            st = os.lstat(name, dir_fd=dir_fd)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f'symlink refused inside {label}: {rel}')
            if stat.S_ISDIR(st.st_mode):
                if rel not in allowed_dirs:
                    raise ValueError(f'unexpected directory inside {label}: {rel}')
                sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                try:
                    walk(sub_fd, rel)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                if rel not in allowed_limits:
                    raise ValueError(f'unexpected file inside {label}: {rel}')
                if rel in files:
                    raise ValueError(f'duplicate file inside {label}: {rel}')
                f_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
                try:
                    files[rel] = _read_fd_bounded(
                        f_fd, allowed_limits[rel], f'{label}/{rel}', require_nlink_one=True
                    )
                finally:
                    os.close(f_fd)
            else:
                raise ValueError(f'special file refused inside {label}: {rel}')

    try:
        top_fd = os.open(str(root), dir_flags)
    except OSError as exc:
        raise ValueError(f'cannot open {label} {root}: {exc}') from exc
    try:
        walk(top_fd, '')
    finally:
        os.close(top_fd)
    return files


def check_trusted_executable(path: Path, label: str) -> tuple[Path, str]:
    if not isinstance(path, Path) or not str(path) or not path.is_absolute():
        raise ValueError(f'{label} must be a non-empty absolute path')
    try:
        st_l = os.lstat(str(path))
    except OSError as exc:
        raise ValueError(f'cannot stat {label} {path}: {exc}') from exc
    if stat.S_ISLNK(st_l.st_mode) or not stat.S_ISREG(st_l.st_mode):
        raise ValueError(f'{label} must be a regular non-symlinked executable: {path}')
    if not os.access(str(path), os.X_OK):
        raise ValueError(f'{label} is not executable: {path}')
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ValueError(f'cannot open {label} {path}: {exc}') from exc
    try:
        st1 = os.fstat(fd)
        if not stat.S_ISREG(st1.st_mode) or st1.st_size <= 0:
            raise ValueError(f'{label} must be a non-empty regular file: {path}')
        h = hashlib.sha256()
        read_total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            read_total += len(chunk)
            h.update(chunk)
        st2 = os.fstat(fd)
        if read_total != st1.st_size or (st1.st_dev, st1.st_ino, st1.st_size, st1.st_mtime_ns) != (
            st2.st_dev, st2.st_ino, st2.st_size, st2.st_mtime_ns
        ):
            raise ValueError(f'{label} changed while hashing: {path}')
        return path, h.hexdigest()
    finally:
        os.close(fd)


def resolve_canonical_interpreter(exe: str | None = None) -> tuple[Path, str, str]:
    if sys.implementation.name != 'cpython' or sys.version_info < (3, 11):
        raise ValueError('python-pure requires CPython >= 3.11')
    raw = sys.executable if exe is None else exe
    if not isinstance(raw, str) or not raw:
        raise ValueError('python interpreter path is empty')
    raw_path = Path(raw)
    if not raw_path.is_absolute():
        raise ValueError(f'python interpreter path must be absolute: {raw!r}')
    try:
        canonical = raw_path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f'cannot resolve python interpreter {raw!r}: {exc}') from exc
    _, exe_digest = check_trusted_executable(canonical, 'python interpreter')
    version = f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}'
    return canonical, exe_digest, version


def run_bounded_subprocess(
    cmd: list[str],
    *,
    input_bytes: bytes = b'',
    env: dict[str, str] | None = None,
    timeout: float = 15.0,
    max_stdout: int = MAX_SMALL_JSON_BYTES,
    max_stderr: int = MAX_STDERR_BYTES,
    cwd: Path | None = None,
) -> tuple[int, bytes, bytes]:
    if timeout <= 0:
        raise ValueError('subprocess deadline exceeded before launch')
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        start_new_session=True,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    def kill_group() -> None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass

    sel = selectors.DefaultSelector()
    stdin_fd = proc.stdin.fileno()
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()
    os.set_blocking(stdin_fd, False)
    os.set_blocking(stdout_fd, False)
    os.set_blocking(stderr_fd, False)

    stdin_view = memoryview(input_bytes)
    stdin_off = 0
    stdout_buf = bytearray()
    stderr_buf = bytearray()

    try:
        if stdin_view:
            sel.register(stdin_fd, selectors.EVENT_WRITE, 'stdin')
        else:
            proc.stdin.close()
        sel.register(stdout_fd, selectors.EVENT_READ, 'stdout')
        sel.register(stderr_fd, selectors.EVENT_READ, 'stderr')

        end = monotonic() + timeout
        while sel.get_map():
            remaining = end - monotonic()
            if remaining <= 0:
                kill_group()
                raise ValueError(f'subprocess timed out after {timeout:.1f}s')
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                tag = key.data
                if tag == 'stdin':
                    try:
                        written = os.write(stdin_fd, stdin_view[stdin_off:stdin_off + 65536])
                        stdin_off += written
                        if stdin_off >= len(stdin_view):
                            sel.unregister(stdin_fd)
                            proc.stdin.close()
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        sel.unregister(stdin_fd)
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                elif tag == 'stdout':
                    try:
                        chunk = os.read(stdout_fd, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(stdout_fd)
                        proc.stdout.close()
                    else:
                        if len(stdout_buf) + len(chunk) > max_stdout:
                            kill_group()
                            raise ValueError(f'subprocess stdout exceeded {max_stdout} byte limit')
                        stdout_buf.extend(chunk)
                elif tag == 'stderr':
                    try:
                        chunk = os.read(stderr_fd, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(stderr_fd)
                        proc.stderr.close()
                    else:
                        if len(stderr_buf) + len(chunk) > max_stderr:
                            kill_group()
                            raise ValueError(f'subprocess stderr exceeded {max_stderr} byte limit')
                        stderr_buf.extend(chunk)

        remaining = max(0.05, end - monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            kill_group()
            raise ValueError(f'subprocess timed out waiting for exit after {timeout:.1f}s') from exc
        return rc, bytes(stdout_buf), bytes(stderr_buf)
    finally:
        sel.close()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if not stream.closed:
                    stream.close()
            except OSError:
                pass


def _check_ident(name: str, label: str) -> None:
    if not isinstance(name, str) or not name.isascii() or not _IDENT_RE.match(name):
        raise ValueError(f'invalid {label} {name!r}: must match ^[a-z][a-z0-9_]{{0,63}}$')
    if (
        name == 'main'
        or name.startswith('_')
        or name in RUST_KEYWORDS
        or name in RESERVED_PARAM_NAMES
        or name in ALLOWED_BUILTINS
    ):
        raise ValueError(f'forbidden or reserved {label}: {name!r}')


def _tokenize_sig(text: str) -> list[tuple[str, str]]:
    if not isinstance(text, str) or not text.isascii():
        raise ValueError('--sig must be ASCII')
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ' \t\r\n':
            i += 1
            continue
        if text[i:i + 2] == '->':
            tokens.append(('ARROW', '->'))
            i += 2
            continue
        if ch in '(),[]':
            tokens.append((ch, ch))
            i += 1
            continue
        if ch.isalpha() or ch == '_':
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == '_'):
                j += 1
            tokens.append(('IDENT', text[i:j]))
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and text[j].isdigit():
                j += 1
            tokens.append(('INT', text[i:j]))
            i = j
            continue
        raise ValueError(f'unexpected character in signature at offset {i}: {ch!r}')
    return tokens


def _parse_param_type_tokens(tokens: list[tuple[str, str]], pos: int) -> tuple[dict, int]:
    if pos >= len(tokens) or tokens[pos][0] != 'IDENT':
        raise ValueError('expected parameter type identifier')
    name = tokens[pos][1]
    pos += 1
    if name in SUPPORTED_SCALARS:
        return {'kind': 'scalar', 'ty': name}, pos
    if name == 'bytes':
        if pos < len(tokens) and tokens[pos][0] == '[':
            pos += 1
            if pos >= len(tokens) or tokens[pos][0] != 'INT':
                raise ValueError('expected positive integer length inside bytes[N]')
            raw_len = tokens[pos][1]
            if len(raw_len) > 5 or (len(raw_len) > 1 and raw_len.startswith('0')):
                raise ValueError(f'invalid bytes[N] length: {raw_len}')
            arr_len = int(raw_len)
            if not (1 <= arr_len <= MAX_BYTE_ARRAY_LEN):
                raise ValueError(f'bytes[N] length {arr_len} out of allowed range 1..={MAX_BYTE_ARRAY_LEN}')
            pos += 1
            if pos >= len(tokens) or tokens[pos][0] != ']':
                raise ValueError('expected `]` after bytes[N] length')
            pos += 1
            return {'kind': 'byte_array', 'len': arr_len, 'is_ref': False}, pos
        return {'kind': 'byte_slice'}, pos
    raise ValueError(f'unsupported parameter type: {name!r}')


def _parse_ret_type_tokens(tokens: list[tuple[str, str]], pos: int) -> tuple[dict, int]:
    if pos >= len(tokens) or tokens[pos][0] != 'IDENT':
        raise ValueError('expected return type identifier')
    name = tokens[pos][1]
    pos += 1
    if name in SUPPORTED_SCALARS:
        return {'kind': 'scalar', 'ty': name}, pos
    if name == 'Option':
        if pos >= len(tokens) or tokens[pos][0] != '[':
            raise ValueError('expected `[` after Option')
        pos += 1
        if pos >= len(tokens) or tokens[pos][0] != 'IDENT':
            raise ValueError('expected scalar inner type in Option[T]')
        inner = tokens[pos][1]
        if inner not in SUPPORTED_SCALARS:
            raise ValueError(f'unsupported Option inner type: {inner!r}')
        pos += 1
        if pos >= len(tokens) or tokens[pos][0] != ']':
            raise ValueError('expected `]` after Option[T]')
        pos += 1
        return {'kind': 'option', 'inner': inner}, pos
    raise ValueError(f'unsupported return type: {name!r}')


def parse_sig_string(sig_str: str) -> tuple[list[dict], dict]:
    tokens = _tokenize_sig(sig_str)
    pos = 0
    if pos >= len(tokens) or tokens[pos][0] != '(':
        raise ValueError('--sig must start with `(`')
    pos += 1
    params: list[dict] = []
    if pos < len(tokens) and tokens[pos][0] != ')':
        while True:
            ty, pos = _parse_param_type_tokens(tokens, pos)
            params.append(ty)
            if len(params) > MAX_ARITY:
                raise ValueError(f'at most {MAX_ARITY} parameters supported')
            if pos < len(tokens) and tokens[pos][0] == ',':
                pos += 1
                continue
            break
    if pos >= len(tokens) or tokens[pos][0] != ')':
        raise ValueError('expected `)` in --sig')
    pos += 1
    if pos >= len(tokens) or tokens[pos][0] != 'ARROW':
        raise ValueError('expected `->` in --sig')
    pos += 1
    ret_ty, pos = _parse_ret_type_tokens(tokens, pos)
    if pos != len(tokens):
        raise ValueError(f'unexpected trailing tokens in --sig: {tokens[pos][1]!r}')
    return params, ret_ty


def _parse_param_annotation(node: ast.AST | None) -> tuple[str, dict | None]:
    """Return ('coarse_int', None) or ('exact', ArgTy)."""
    if node is None:
        raise ValueError('unannotated parameter is refused')
    if isinstance(node, ast.Name):
        if node.id == 'bool':
            return 'exact', {'kind': 'scalar', 'ty': 'bool'}
        if node.id == 'bytes':
            return 'exact', {'kind': 'byte_slice'}
        if node.id == 'int':
            return 'coarse_int', None
        raise ValueError(f'unsupported parameter annotation: {node.id!r}')
    if isinstance(node, ast.Constant) and type(node.value) is str:
        tokens = _tokenize_sig(node.value)
        ty, pos = _parse_param_type_tokens(tokens, 0)
        if pos != len(tokens):
            raise ValueError(f'invalid parameter type string: {node.value!r}')
        return 'exact', ty
    raise ValueError('parameter annotation must be bool, bytes, int, or exact string literal type')


def _parse_ret_annotation(node: ast.AST | None) -> tuple[str, dict | None]:
    """Return ('coarse_int'|'coarse_opt_int', None) or ('exact', RetTy)."""
    if node is None:
        raise ValueError('unannotated return type is refused')
    if isinstance(node, ast.Name):
        if node.id == 'bool':
            return 'exact', {'kind': 'scalar', 'ty': 'bool'}
        if node.id == 'int':
            return 'coarse_int', None
        raise ValueError(f'unsupported return annotation: {node.id!r}')
    if (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.BitOr)
        and isinstance(node.left, ast.Name)
        and isinstance(node.right, ast.Constant)
        and node.right.value is None
    ):
        if node.left.id == 'bool':
            return 'exact', {'kind': 'option', 'inner': 'bool'}
        if node.left.id == 'int':
            return 'coarse_opt_int', None
        raise ValueError(f'unsupported union return annotation: {node.left.id!r} | None')
    if isinstance(node, ast.Constant) and type(node.value) is str:
        tokens = _tokenize_sig(node.value)
        ty, pos = _parse_ret_type_tokens(tokens, 0)
        if pos != len(tokens):
            raise ValueError(f'invalid return type string: {node.value!r}')
        return 'exact', ty
    raise ValueError('return annotation must be bool, int, bool|None, int|None, or exact string literal type')


def _check_sibling_annotation(node: ast.AST | None) -> None:
    if node is None:
        return
    if isinstance(node, ast.Name) and node.id in ('int', 'bool', 'bytes'):
        return
    if isinstance(node, ast.Constant) and type(node.value) is str:
        return
    if (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.BitOr)
        and isinstance(node.left, ast.Name)
        and node.left.id in ('int', 'bool')
        and isinstance(node.right, ast.Constant)
        and node.right.value is None
    ):
        return
    raise ValueError('sibling function has non-static or executable annotation')


def _is_docstring_expr(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and type(node.value.value) is str
    )


def _check_ast_depth_and_count(root: ast.AST, *, max_depth: int, max_nodes: int | None) -> int:
    stack: list[tuple[ast.AST, int]] = [(root, 0)]
    count = 0
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f'AST nesting depth exceeds {max_depth}')
        count += 1
        if max_nodes is not None and count > max_nodes:
            raise ValueError(f'AST node count exceeds {max_nodes}')
        for child in ast.iter_child_nodes(node):
            stack.append((child, depth + 1))
    return count


def _check_sibling_function(fn: ast.FunctionDef) -> None:
    if fn.decorator_list:
        raise ValueError(f'sibling function {fn.name!r} uses decorators')
    if getattr(fn, 'type_params', []):
        raise ValueError(f'sibling function {fn.name!r} uses type_params')
    if getattr(fn, 'type_comment', None) is not None:
        raise ValueError(f'sibling function {fn.name!r} uses type_comment')
    args = fn.args
    if args.defaults or any(d is not None for d in args.kw_defaults):
        raise ValueError(f'sibling function {fn.name!r} uses default argument expressions')
    all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
    if args.vararg is not None:
        all_args.append(args.vararg)
    if args.kwarg is not None:
        all_args.append(args.kwarg)
    for a in all_args:
        _check_sibling_annotation(a.annotation)
    _check_sibling_annotation(fn.returns)

    stack: list[ast.AST] = list(fn.body)
    while stack:
        node = stack.pop()
        if not isinstance(node, _SIBLING_ALLOWED_NODES) or isinstance(node, ast.FunctionDef):
            raise ValueError(
                f'sibling function {fn.name!r} contains disallowed AST node {type(node).__name__}'
            )
        if isinstance(node, ast.Call):
            if (
                not isinstance(node.func, ast.Name)
                or node.func.id not in ALLOWED_CALLS
                or node.keywords
                or any(isinstance(a, ast.Starred) for a in node.args)
            ):
                raise ValueError(f'sibling function {fn.name!r} contains disallowed call')
        if isinstance(node, ast.Expr):
            if not _is_docstring_expr(node):
                raise ValueError(f'sibling function {fn.name!r} contains non-docstring expression statement')
        for child in ast.iter_child_nodes(node):
            stack.append(child)


def decode_and_parse_source(source_bytes: bytes) -> ast.Module:
    if not source_bytes:
        raise ValueError('source file is empty')
    if len(source_bytes) > MAX_SOURCE_BYTES:
        raise ValueError(f'source file exceeds {MAX_SOURCE_BYTES} byte limit')
    if source_bytes.startswith(b'\xef\xbb\xbf'):
        raise ValueError('UTF-8 BOM is refused')
    if b'\x00' in source_bytes:
        raise ValueError('NUL byte in source is refused')
    try:
        source_text = source_bytes.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ValueError(f'source file is not valid UTF-8: {exc}') from exc

    for line in source_text.splitlines()[:2]:
        if _COOKIE_RE.search(line):
            raise ValueError('PEP 263 coding cookie is refused')

    try:
        for tok in tokenize.generate_tokens(io.StringIO(source_text).readline):
            if tok.type == tokenize.NAME and not tok.string.isascii():
                raise ValueError(f'non-ASCII identifier refused: {tok.string!r}')
    except (tokenize.TokenError, IndentationError) as exc:
        raise ValueError(f'tokenization failed: {exc}') from exc

    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', SyntaxWarning)
            warnings.simplefilter('error', DeprecationWarning)
            tree = ast.parse(source_text, filename='<python-pure>', type_comments=False)
    except (SyntaxError, SyntaxWarning, DeprecationWarning, RecursionError, MemoryError, ValueError) as exc:
        raise ValueError(f'AST parse failed: {exc}') from exc

    _check_ast_depth_and_count(tree, max_depth=MAX_AST_DEPTH, max_nodes=None)
    return tree


def _format_sig_human(sig_dict: dict) -> str:
    def fmt_arg(ty: dict) -> str:
        if ty['kind'] == 'scalar':
            return ty['ty']
        if ty['kind'] == 'byte_slice':
            return '&[u8]'
        if ty['kind'] == 'byte_array':
            return f"[u8; {ty['len']}]"
        raise ValueError(f'unexpected arg kind: {ty}')

    def fmt_ret(ty: dict) -> str:
        if ty['kind'] == 'scalar':
            return ty['ty']
        if ty['kind'] == 'option':
            return f"Option<{ty['inner']}>"
        raise ValueError(f'unexpected ret kind: {ty}')

    params = ', '.join(f"{p['name']}: {fmt_arg(p['ty'])}" for p in sig_dict['params'])
    return f"{sig_dict['name']}({params}) -> {fmt_ret(sig_dict['ret'])}"


def _check_unexpected_fields(node: ast.AST, expected: tuple[str, ...]) -> None:
    for field in node._fields:
        if field not in expected:
            val = getattr(node, field, None)
            if val not in (None, [], ()):
                raise ValueError(f'disallowed AST field {type(node).__name__}.{field}')


def _check_function_body(fn_node: ast.FunctionDef, sig_dict: dict) -> None:
    var_types: dict[str, str] = {}
    bound: set[str] = set()
    bytes_params: set[str] = set()
    for p in sig_dict['params']:
        pname = p['name']
        pty = p['ty']
        if pty['kind'] == 'scalar':
            var_types[pname] = 'bool' if pty['ty'] == 'bool' else 'int'
        else:
            var_types[pname] = 'bytes'
            bytes_params.add(pname)
        bound.add(pname)

    ret_dict = sig_dict['ret']
    if ret_dict['kind'] == 'scalar':
        ret_static = 'bool' if ret_dict['ty'] == 'bool' else 'int'
        ret_is_option = False
    elif ret_dict['kind'] == 'option':
        ret_static = 'bool' if ret_dict['inner'] == 'bool' else 'int'
        ret_is_option = True
    else:
        raise ValueError('unsupported return kind')

    def check_expr(node: ast.AST, cur_bound: set[str]) -> str:
        if isinstance(node, ast.Constant):
            _check_unexpected_fields(node, ('value', 'kind'))
            if getattr(node, 'kind', None) is not None:
                raise ValueError('constant kind prefix refused')
            v = node.value
            if type(v) is bool:
                return 'bool'
            if type(v) is int:
                return 'int'
            raise ValueError(f'unsupported constant literal type: {type(v).__name__}')
        if isinstance(node, ast.Name):
            _check_unexpected_fields(node, ('id', 'ctx'))
            if not isinstance(node.ctx, ast.Load):
                raise ValueError('expected Load context for expression Name')
            if node.id not in cur_bound:
                raise ValueError(f'unassigned or free variable: {node.id!r}')
            return var_types[node.id]
        if isinstance(node, ast.UnaryOp):
            _check_unexpected_fields(node, ('op', 'operand'))
            op_ty = check_expr(node.operand, cur_bound)
            if isinstance(node.op, (ast.UAdd, ast.USub, ast.Invert)):
                if op_ty != 'int':
                    raise ValueError(f'unary {type(node.op).__name__} requires int, got {op_ty}')
                return 'int'
            if isinstance(node.op, ast.Not):
                if op_ty != 'bool':
                    raise ValueError(f'unary not requires bool, got {op_ty}')
                return 'bool'
            raise ValueError(f'disallowed unary op: {type(node.op).__name__}')
        if isinstance(node, ast.BinOp):
            _check_unexpected_fields(node, ('left', 'op', 'right'))
            if not isinstance(node.op, _ALLOWED_BINOPS):
                raise ValueError(f'disallowed binary op: {type(node.op).__name__}')
            lty = check_expr(node.left, cur_bound)
            rty = check_expr(node.right, cur_bound)
            if lty != 'int' or rty != 'int':
                raise ValueError(f'binary {type(node.op).__name__} requires (int, int), got ({lty}, {rty})')
            return 'int'
        if isinstance(node, ast.BoolOp):
            _check_unexpected_fields(node, ('op', 'values'))
            if not isinstance(node.op, (ast.And, ast.Or)) or len(node.values) < 2:
                raise ValueError('invalid BoolOp')
            for val in node.values:
                if check_expr(val, cur_bound) != 'bool':
                    raise ValueError('and/or operands must be bool (no truthiness coercion)')
            return 'bool'
        if isinstance(node, ast.Compare):
            _check_unexpected_fields(node, ('left', 'ops', 'comparators'))
            if not node.ops or len(node.ops) != len(node.comparators):
                raise ValueError('malformed comparison')
            if all(isinstance(op, _ORDER_CMPOPS) for op in node.ops):
                if check_expr(node.left, cur_bound) != 'int':
                    raise ValueError('ordering comparison requires int')
                for comp in node.comparators:
                    if check_expr(comp, cur_bound) != 'int':
                        raise ValueError('ordering comparison requires int')
                return 'bool'
            if len(node.ops) == 1 and isinstance(node.ops[0], _EQ_CMPOPS):
                lty = check_expr(node.left, cur_bound)
                rty = check_expr(node.comparators[0], cur_bound)
                if lty != rty or lty not in ('int', 'bool'):
                    raise ValueError(f'equality comparison requires matching int/bool types, got ({lty}, {rty})')
                return 'bool'
            raise ValueError('disallowed comparison operator or mixed comparison chain')
        if isinstance(node, ast.IfExp):
            _check_unexpected_fields(node, ('test', 'body', 'orelse'))
            if check_expr(node.test, cur_bound) != 'bool':
                raise ValueError('conditional expression test must be bool')
            bty = check_expr(node.body, cur_bound)
            oty = check_expr(node.orelse, cur_bound)
            if bty != oty or bty not in ('int', 'bool'):
                raise ValueError(f'conditional expression arms must have identical int/bool type, got ({bty}, {oty})')
            return bty
        if isinstance(node, ast.Subscript):
            _check_unexpected_fields(node, ('value', 'slice', 'ctx'))
            if not isinstance(node.ctx, ast.Load):
                raise ValueError('subscript mutation is refused')
            if not isinstance(node.value, ast.Name) or node.value.id not in bytes_params or node.value.id not in cur_bound:
                raise ValueError('subscript base must be a bytes parameter')
            if isinstance(node.slice, ast.Slice):
                raise ValueError('slice expressions are refused')
            if check_expr(node.slice, cur_bound) != 'int':
                raise ValueError('subscript index must be int')
            return 'int'
        if isinstance(node, ast.Call):
            _check_unexpected_fields(node, ('func', 'args', 'keywords'))
            if node.keywords or any(isinstance(a, ast.Starred) for a in node.args):
                raise ValueError('keyword or starred call arguments are refused')
            if not isinstance(node.func, ast.Name):
                raise ValueError('only bare builtin calls are allowed')
            fname = node.func.id
            if fname == 'len':
                if (
                    len(node.args) != 1
                    or not isinstance(node.args[0], ast.Name)
                    or not isinstance(node.args[0].ctx, ast.Load)
                    or node.args[0].id not in bytes_params
                    or node.args[0].id not in cur_bound
                ):
                    raise ValueError('len() requires a single bytes parameter')
                _check_unexpected_fields(node.args[0], ('id', 'ctx'))
                return 'int'
            if fname == 'abs':
                if len(node.args) != 1 or check_expr(node.args[0], cur_bound) != 'int':
                    raise ValueError('abs() requires a single int argument')
                return 'int'
            if fname in ('min', 'max'):
                if len(node.args) < 2 or any(check_expr(a, cur_bound) != 'int' for a in node.args):
                    raise ValueError(f'{fname}() requires at least two int arguments')
                return 'int'
            raise ValueError(f'disallowed function call: {fname!r}')
        raise ValueError(f'disallowed expression node: {type(node).__name__}')

    def check_return_expr(node: ast.AST, cur_bound: set[str]) -> None:
        if ret_is_option:
            if isinstance(node, ast.Constant) and node.value is None:
                _check_unexpected_fields(node, ('value', 'kind'))
                return
            if isinstance(node, ast.IfExp):
                _check_unexpected_fields(node, ('test', 'body', 'orelse'))
                if check_expr(node.test, cur_bound) != 'bool':
                    raise ValueError('return IfExp test must be bool')
                check_return_expr(node.body, cur_bound)
                check_return_expr(node.orelse, cur_bound)
                return
        got = check_expr(node, cur_bound)
        if got != ret_static:
            raise ValueError(f'return expression type {got} does not match declared return type {ret_static}')

    def bind_target(target: ast.AST, ty: str, cur_bound: set[str]) -> set[str]:
        if not isinstance(target, ast.Name) or not isinstance(target.ctx, ast.Store):
            raise ValueError('assignment target must be a single plain variable name')
        name = target.id
        if name in bytes_params:
            raise ValueError(f'cannot rebind bytes parameter {name!r}')
        _check_ident(name, 'local variable')
        if name in var_types and var_types[name] != ty:
            raise ValueError(f'variable {name!r} cannot change type from {var_types[name]} to {ty}')
        var_types[name] = ty
        return cur_bound | {name}

    def check_block(stmts: list[ast.stmt], cur_bound: set[str], in_loop: bool) -> tuple[bool, set[str], bool]:
        if not stmts:
            return True, cur_bound, False
        falls_through = True
        all_return = False
        b = set(cur_bound)
        for stmt in stmts:
            if not falls_through:
                raise ValueError('unreachable statement after return/break/continue')
            if isinstance(stmt, ast.Assign):
                _check_unexpected_fields(stmt, ('targets', 'value', 'type_comment'))
                if getattr(stmt, 'type_comment', None) is not None or len(stmt.targets) != 1:
                    raise ValueError('only single-target assignment without type comments is allowed')
                rhs_ty = check_expr(stmt.value, b)
                if rhs_ty not in ('int', 'bool'):
                    raise ValueError(f'assignment RHS must be int or bool, got {rhs_ty}')
                b = bind_target(stmt.targets[0], rhs_ty, b)
            elif isinstance(stmt, ast.AnnAssign):
                _check_unexpected_fields(stmt, ('target', 'annotation', 'value', 'simple'))
                if stmt.simple != 1 or stmt.value is None:
                    raise ValueError('AnnAssign requires simple=1 and an initializer value')
                if not isinstance(stmt.annotation, ast.Name) or stmt.annotation.id not in ('int', 'bool'):
                    raise ValueError('local variable annotation must be bare int or bool')
                rhs_ty = check_expr(stmt.value, b)
                if rhs_ty != stmt.annotation.id:
                    raise ValueError(f'AnnAssign annotation {stmt.annotation.id} mismatches RHS type {rhs_ty}')
                b = bind_target(stmt.target, rhs_ty, b)
            elif isinstance(stmt, ast.AugAssign):
                _check_unexpected_fields(stmt, ('target', 'op', 'value'))
                if not isinstance(stmt.target, ast.Name) or not isinstance(stmt.target.ctx, ast.Store):
                    raise ValueError('AugAssign target must be a plain variable name')
                name = stmt.target.id
                if name not in b or var_types.get(name) != 'int':
                    raise ValueError(f'AugAssign target {name!r} must be an already-bound int variable')
                if not isinstance(stmt.op, _ALLOWED_BINOPS):
                    raise ValueError(f'disallowed AugAssign op: {type(stmt.op).__name__}')
                if check_expr(stmt.value, b) != 'int':
                    raise ValueError('AugAssign RHS must be int')
            elif isinstance(stmt, ast.If):
                _check_unexpected_fields(stmt, ('test', 'body', 'orelse'))
                if check_expr(stmt.test, b) != 'bool':
                    raise ValueError('if condition must be bool (no truthiness coercion)')
                b_ft, b_bound, b_ret = check_block(stmt.body, set(b), in_loop)
                if stmt.orelse:
                    e_ft, e_bound, e_ret = check_block(stmt.orelse, set(b), in_loop)
                else:
                    e_ft, e_bound, e_ret = True, set(b), False
                if b_ft and e_ft:
                    falls_through = True
                    b = b_bound & e_bound
                    all_return = False
                elif b_ft:
                    falls_through = True
                    b = b_bound
                    all_return = False
                elif e_ft:
                    falls_through = True
                    b = e_bound
                    all_return = False
                else:
                    falls_through = False
                    all_return = b_ret and e_ret
            elif isinstance(stmt, ast.While):
                _check_unexpected_fields(stmt, ('test', 'body', 'orelse'))
                if stmt.orelse:
                    raise ValueError('while ... else is refused')
                if check_expr(stmt.test, b) != 'bool':
                    raise ValueError('while condition must be bool (no truthiness coercion)')
                check_block(stmt.body, set(b), True)
                falls_through = True
                all_return = False
            elif isinstance(stmt, ast.For):
                _check_unexpected_fields(stmt, ('target', 'iter', 'body', 'orelse', 'type_comment'))
                if stmt.orelse or getattr(stmt, 'type_comment', None) is not None:
                    raise ValueError('for ... else and type comments are refused')
                it = stmt.iter
                if isinstance(it, ast.Name):
                    if it.id not in bytes_params or it.id not in b:
                        raise ValueError(f'for-loop iterable {it.id!r} must be a bytes parameter')
                elif isinstance(it, ast.Call):
                    _check_unexpected_fields(it, ('func', 'args', 'keywords'))
                    if (
                        not isinstance(it.func, ast.Name)
                        or it.func.id != 'range'
                        or it.keywords
                        or not (1 <= len(it.args) <= 3)
                        or any(isinstance(a, ast.Starred) for a in it.args)
                        or any(check_expr(a, b) != 'int' for a in it.args)
                    ):
                        raise ValueError('for-loop range() requires 1..3 int positional arguments')
                else:
                    raise ValueError('for-loop iterable must be range(...) or a bytes parameter')
                loop_bound = bind_target(stmt.target, 'int', set(b))
                check_block(stmt.body, loop_bound, True)
                falls_through = True
                all_return = False
            elif isinstance(stmt, (ast.Break, ast.Continue)):
                _check_unexpected_fields(stmt, ())
                if not in_loop:
                    raise ValueError(f'{type(stmt).__name__.lower()} outside loop')
                falls_through = False
                all_return = False
            elif isinstance(stmt, ast.Pass):
                _check_unexpected_fields(stmt, ())
            elif isinstance(stmt, ast.Return):
                _check_unexpected_fields(stmt, ('value',))
                if stmt.value is None:
                    raise ValueError('bare return without explicit value is refused')
                check_return_expr(stmt.value, b)
                falls_through = False
                all_return = True
            else:
                raise ValueError(f'disallowed statement node: {type(stmt).__name__}')
        return falls_through, b, all_return

    body_stmts = list(fn_node.body)
    if body_stmts and _is_docstring_expr(body_stmts[0]):
        body_stmts = body_stmts[1:]
    if not body_stmts:
        raise ValueError('function body is empty')
    falls_through, _, all_return = check_block(body_stmts, bound, False)
    if falls_through or not all_return:
        raise ValueError('function does not definitely return on all paths')


def extract_body_literals(fn_node: ast.FunctionDef) -> list[int]:
    lits: set[int] = set()
    lo_128 = -(1 << 127)
    hi_128 = (1 << 127) - 1

    body = list(fn_node.body)
    if body and _is_docstring_expr(body[0]):
        body = body[1:]

    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if (
            isinstance(node, ast.UnaryOp)
            and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant)
            and type(node.operand.value) is int
        ):
            val = -node.operand.value
            if lo_128 <= val <= hi_128:
                lits.add(val)
            continue
        if isinstance(node, ast.Constant) and type(node.value) is int:
            val = node.value
            if lo_128 <= val <= hi_128:
                lits.add(val)
            continue
        for child in ast.iter_child_nodes(node):
            stack.append(child)

    if len(lits) > MAX_BODY_LITERALS:
        raise ValueError(f'distinct integer literals ({len(lits)}) exceed {MAX_BODY_LITERALS} limit')
    return sorted(lits)


def _strip_annotations_for_compile(fn_node: ast.FunctionDef) -> ast.FunctionDef:
    fn_clone = copy.deepcopy(fn_node)
    for a in fn_clone.args.args:
        a.annotation = None
    fn_clone.returns = None
    if fn_clone.body and _is_docstring_expr(fn_clone.body[0]):
        fn_clone.body = fn_clone.body[1:]

    class _StripAnnAssign(ast.NodeTransformer):
        def visit_AnnAssign(self, node: ast.AnnAssign) -> ast.AST:
            assert node.value is not None
            return ast.copy_location(
                ast.Assign(targets=[node.target], value=self.visit(node.value)),
                node,
            )

    fn_clone = _StripAnnAssign().visit(fn_clone)
    assert isinstance(fn_clone, ast.FunctionDef)
    ast.fix_missing_locations(fn_clone)
    return fn_clone


def check_and_prepare_source(
    source_bytes: bytes,
    unit_name: str,
    sig_str: str | None,
    max_slice_len: int,
) -> tuple[dict, str, list[int], object]:
    """Single source-of-truth checked-to-executed frontend used by both analyze and observe."""
    if not isinstance(max_slice_len, int) or isinstance(max_slice_len, bool) or not (1 <= max_slice_len <= MAX_ALLOWED_SLICE_LEN):
        raise ValueError(f'--max-slice-len must be in 1..={MAX_ALLOWED_SLICE_LEN}')
    _check_ident(unit_name, 'unit name')
    tree = decode_and_parse_source(source_bytes)
    if not isinstance(tree, ast.Module) or getattr(tree, 'type_ignores', []):
        raise ValueError('invalid Python module AST')

    target_fn: ast.FunctionDef | None = None
    seen_defs: set[str] = set()
    for idx, stmt in enumerate(tree.body):
        if idx == 0 and _is_docstring_expr(stmt):
            continue
        if not isinstance(stmt, ast.FunctionDef):
            raise ValueError(f'top-level {type(stmt).__name__} is refused (pure defs only)')
        if stmt.name in seen_defs:
            raise ValueError(f'duplicate top-level function definition: {stmt.name!r}')
        seen_defs.add(stmt.name)
        if stmt.name in ALLOWED_BUILTINS or stmt.name.startswith('_'):
            raise ValueError(f'top-level function {stmt.name!r} shadows builtin or starts with _')
        if stmt.name == unit_name:
            target_fn = stmt
        else:
            _check_sibling_function(stmt)

    if target_fn is None:
        raise ValueError(f'top-level function {unit_name!r} not found')

    _check_ast_depth_and_count(target_fn, max_depth=MAX_AST_DEPTH, max_nodes=MAX_AST_NODES)
    _check_unexpected_fields(target_fn, ('name', 'args', 'body', 'decorator_list', 'returns', 'type_comment', 'type_params'))
    if target_fn.decorator_list:
        raise ValueError('decorators are refused')
    if getattr(target_fn, 'type_params', []):
        raise ValueError('PEP 695 type_params are refused')
    if getattr(target_fn, 'type_comment', None) is not None:
        raise ValueError('type comments are refused')

    args = target_fn.args
    _check_unexpected_fields(args, ('posonlyargs', 'args', 'vararg', 'kwonlyargs', 'kw_defaults', 'kwarg', 'defaults'))
    if (
        args.posonlyargs
        or args.vararg is not None
        or args.kwonlyargs
        or args.kw_defaults
        or args.kwarg is not None
        or args.defaults
    ):
        raise ValueError('only plain required positional parameters are supported')
    if len(args.args) > MAX_ARITY:
        raise ValueError(f'function has {len(args.args)} parameters (max {MAX_ARITY})')

    param_anns: list[tuple[str, str, dict | None]] = []
    seen_params: set[str] = set()
    for a in args.args:
        _check_unexpected_fields(a, ('arg', 'annotation', 'type_comment'))
        if getattr(a, 'type_comment', None) is not None:
            raise ValueError('parameter type comments are refused')
        _check_ident(a.arg, 'parameter name')
        if a.arg in seen_params:
            raise ValueError(f'duplicate parameter name: {a.arg!r}')
        seen_params.add(a.arg)
        kind, exact_ty = _parse_param_annotation(a.annotation)
        param_anns.append((a.arg, kind, exact_ty))

    ret_kind, ret_exact = _parse_ret_annotation(target_fn.returns)

    if sig_str is not None:
        sig_params, sig_ret = parse_sig_string(sig_str)
        if len(sig_params) != len(param_anns):
            raise ValueError(f'--sig arity ({len(sig_params)}) does not match function arity ({len(param_anns)})')
        resolved_params = []
        for (pname, pkind, pexact), sty in zip(param_anns, sig_params, strict=True):
            if pkind == 'coarse_int':
                if sty['kind'] != 'scalar' or sty['ty'] not in SUPPORTED_INT_SCALARS:
                    raise ValueError(f'--sig type for int parameter {pname!r} must be an integer scalar')
                resolved_params.append({'name': pname, 'is_mut': False, 'ty': sty})
            else:
                if sty != pexact:
                    raise ValueError(f'--sig type for {pname!r} conflicts with in-source annotation')
                resolved_params.append({'name': pname, 'is_mut': False, 'ty': pexact})
        if ret_kind == 'coarse_int':
            if sig_ret['kind'] != 'scalar' or sig_ret['ty'] not in SUPPORTED_INT_SCALARS:
                raise ValueError('--sig return type for int return must be an integer scalar')
            resolved_ret = sig_ret
        elif ret_kind == 'coarse_opt_int':
            if sig_ret['kind'] != 'option' or sig_ret['inner'] not in SUPPORTED_INT_SCALARS:
                raise ValueError('--sig return type for int | None must be Option[<int scalar>]')
            resolved_ret = sig_ret
        else:
            if sig_ret != ret_exact:
                raise ValueError('--sig return type conflicts with in-source annotation')
            resolved_ret = ret_exact
    else:
        resolved_params = []
        for pname, pkind, pexact in param_anns:
            if pkind != 'exact' or pexact is None:
                raise ValueError(f'coarse int annotation on parameter {pname!r} requires --sig')
            resolved_params.append({'name': pname, 'is_mut': False, 'ty': pexact})
        if ret_kind != 'exact' or ret_exact is None:
            raise ValueError('coarse int return annotation requires --sig')
        resolved_ret = ret_exact

    worst_width = 1 if not resolved_params else 0
    for p in resolved_params:
        pty = p['ty']
        if pty['kind'] == 'scalar':
            worst_width += SCALAR_WIDTH[pty['ty']]
        elif pty['kind'] == 'byte_array':
            worst_width += pty['len']
        elif pty['kind'] == 'byte_slice':
            worst_width += 4 + max_slice_len
    if worst_width > MAX_RECORD_WIDTH:
        raise ValueError(f'worst-case wire record width ({worst_width} B) exceeds {MAX_RECORD_WIDTH} B limit')

    sig_dict = {'name': target_fn.name, 'params': resolved_params, 'ret': resolved_ret}
    _check_function_body(target_fn, sig_dict)
    body_literals = extract_body_literals(target_fn)

    unit_key = f'python::{target_fn.name}'
    ast_fp = hashlib.sha256(canonical_encode({
        'ast': ast.dump(target_fn, include_attributes=False),
        'unit_key': unit_key,
        'signature': sig_dict,
        'max_slice_len': max_slice_len,
    })).hexdigest()

    stripped_fn = _strip_annotations_for_compile(target_fn)
    mod = ast.Module(body=[stripped_fn], type_ignores=[])
    try:
        code_obj = compile(mod, '<python-pure>', 'exec')
    except (SyntaxError, RecursionError, MemoryError, ValueError) as exc:
        raise ValueError(f'compile failed: {exc}') from exc

    return sig_dict, ast_fp, body_literals, code_obj


def decode_wire_record(sig_dict: dict, max_slice_len: int, buf: bytes | memoryview, pos: int) -> tuple[list, int]:
    params = sig_dict['params']
    total = len(buf)
    if not params:
        if pos >= total:
            raise ValueError('truncated zero-arity record')
        if buf[pos] != 0:
            raise ValueError(f'invalid zero-arity trigger byte {buf[pos]:#x}')
        return [], pos + 1

    args: list = []
    for p in params:
        pty = p['ty']
        kind = pty['kind']
        if kind == 'scalar':
            ty = pty['ty']
            if ty == 'bool':
                if pos >= total:
                    raise ValueError('truncated bool input')
                b = buf[pos]
                if b > 1:
                    raise ValueError(f'invalid bool input byte {b:#x}')
                args.append(b == 1)
                pos += 1
            else:
                w = SCALAR_WIDTH[ty]
                if pos + w > total:
                    raise ValueError(f'truncated {ty} input')
                args.append(struct.unpack_from(SCALAR_STRUCT[ty], buf, pos)[0])
                pos += w
        elif kind == 'byte_array':
            n = pty['len']
            if pos + n > total:
                raise ValueError(f'truncated bytes[{n}] input')
            args.append(bytes(buf[pos:pos + n]))
            pos += n
        elif kind == 'byte_slice':
            if pos + 4 > total:
                raise ValueError('truncated slice length header')
            n = struct.unpack_from('<I', buf, pos)[0]
            pos += 4
            if n > max_slice_len:
                raise ValueError(f'slice length {n} exceeds max_slice_len {max_slice_len}')
            if pos + n > total:
                raise ValueError('truncated slice payload')
            args.append(bytes(buf[pos:pos + n]))
            pos += n
        else:
            raise ValueError(f'unsupported input parameter kind: {kind!r}')
    return args, pos


def split_wire_input_records(sig_dict: dict, max_slice_len: int, batch_bytes: bytes) -> list[bytes]:
    if len(batch_bytes) > MAX_STREAM_BYTES:
        raise ValueError(f'wire input batch exceeds {MAX_STREAM_BYTES} B')
    records: list[bytes] = []
    mv = memoryview(batch_bytes)
    pos = 0
    n = len(batch_bytes)
    while pos < n:
        start = pos
        _, pos = decode_wire_record(sig_dict, max_slice_len, mv, pos)
        if pos <= start:
            raise ValueError('zero-progress wire record')
        records.append(batch_bytes[start:pos])
    return records


def _encode_scalar_ret(ty: str, val) -> bytes:
    if ty == 'bool':
        if type(val) is not bool:
            raise ValueError(f'expected exact bool return, got {type(val).__name__}')
        return b'\x01' if val else b'\x00'
    if type(val) is not int:
        raise ValueError(f'expected exact int return for {ty}, got {type(val).__name__}')
    lo, hi = SCALAR_BOUNDS[ty]
    if not (lo <= val <= hi):
        raise ValueError(f'return value {val} out of {ty} range [{lo}, {hi}]')
    return struct.pack(SCALAR_STRUCT[ty], val)


def encode_wire_ret(ret_dict: dict, val) -> bytes:
    kind = ret_dict['kind']
    if kind == 'scalar':
        return _encode_scalar_ret(ret_dict['ty'], val)
    if kind == 'option':
        if val is None:
            return b'\x00'
        return b'\x01' + _encode_scalar_ret(ret_dict['inner'], val)
    raise ValueError(f'unsupported return kind: {kind!r}')


def decode_wire_outputs(ret_dict: dict, out_bytes: bytes, expected_count: int) -> list[bytes]:
    if len(out_bytes) > MAX_STREAM_BYTES:
        raise ValueError(f'wire output exceeds {MAX_STREAM_BYTES} B')
    kind = ret_dict['kind']
    pos = 0
    total = len(out_bytes)
    records: list[bytes] = []
    while pos < total:
        start = pos
        if kind == 'scalar':
            ty = ret_dict['ty']
            if ty == 'bool':
                b = out_bytes[pos]
                if b > 1:
                    raise ValueError(f'non-canonical bool output byte {b:#x}')
                pos += 1
            else:
                w = SCALAR_WIDTH[ty]
                if pos + w > total:
                    raise ValueError(f'truncated {ty} output record')
                pos += w
        elif kind == 'option':
            tag = out_bytes[pos]
            if tag == 0:
                pos += 1
            elif tag == 1:
                inner = ret_dict['inner']
                if inner == 'bool':
                    if pos + 2 > total:
                        raise ValueError('truncated Some(bool) output record')
                    if out_bytes[pos + 1] > 1:
                        raise ValueError(f'non-canonical Some(bool) byte {out_bytes[pos + 1]:#x}')
                    pos += 2
                else:
                    w = SCALAR_WIDTH[inner]
                    if pos + 1 + w > total:
                        raise ValueError(f'truncated Some({inner}) output record')
                    pos += 1 + w
            else:
                raise ValueError(f'non-canonical Option tag {tag:#x}')
        else:
            raise ValueError(f'unsupported return kind: {kind!r}')
        records.append(out_bytes[start:pos])
    if pos != total:
        raise ValueError('trailing bytes in wire output')
    if len(records) != expected_count:
        raise ValueError(f'wire output record count mismatch: expected {expected_count}, got {len(records)}')
    return records


def _runner_script_path_and_digest() -> tuple[Path, str]:
    script = Path(__file__).resolve(strict=True)
    _, digest = check_trusted_executable_or_regular(script, 'python_pure.py')
    return script, digest


def check_trusted_executable_or_regular(path: Path, label: str) -> tuple[Path, str]:
    try:
        st_l = os.lstat(str(path))
    except OSError as exc:
        raise ValueError(f'cannot stat {label} {path}: {exc}') from exc
    if stat.S_ISLNK(st_l.st_mode) or not stat.S_ISREG(st_l.st_mode):
        raise ValueError(f'{label} must be a regular non-symlinked file: {path}')
    data = read_regular_bounded(path, MAX_GEN_FILE_BYTES, label)
    return path, hashlib.sha256(data).hexdigest()


def compute_reference_sha256(
    *,
    source_sha256: str,
    interpreter_sha256: str,
    runner_sha256: str,
    unit_key: str,
    sig_dict: dict,
    max_slice_len: int,
) -> str:
    return hashlib.sha256(canonical_encode({
        'schema': 'rattle-anything/python-pure-ref-v1',
        'source_sha256': source_sha256,
        'interpreter_sha256': interpreter_sha256,
        'runner_sha256': runner_sha256,
        'unit_key': unit_key,
        'signature': sig_dict,
        'max_slice_len': max_slice_len,
    })).hexdigest()


def analyze_bytes(
    source_path: Path,
    source_bytes: bytes,
    unit_name: str,
    sig_str: str | None,
    max_slice_len: int,
    *,
    canonical_interpreter: Path,
    interpreter_sha256: str,
    interpreter_version: str,
    timeout: float = 10.0,
) -> dict:
    """Run supervised bounded AST analysis in an isolated child process."""
    if not (1 <= max_slice_len <= MAX_ALLOWED_SLICE_LEN):
        raise ValueError(f'--max-slice-len must be in 1..={MAX_ALLOWED_SLICE_LEN}')
    script_path, runner_sha256 = _runner_script_path_and_digest()
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    cmd = [
        str(canonical_interpreter), '-I', '-S', '-B', str(script_path),
        '--internal-analyze',
        str(canonical_interpreter),
        interpreter_version,
        source_sha256,
        unit_name,
        '' if sig_str is None else sig_str,
        str(max_slice_len),
    ]
    rc, stdout, stderr = run_bounded_subprocess(
        cmd,
        input_bytes=source_bytes,
        env={},
        timeout=timeout,
        max_stdout=MAX_SMALL_JSON_BYTES,
        max_stderr=MAX_STDERR_BYTES,
    )
    if rc != 0:
        msg = stderr.decode('utf-8', errors='replace').strip()
        raise ValueError(msg or f'supervised analysis failed with exit {rc}')
    if stderr:
        raise ValueError(f'unexpected stderr from supervised analysis: {stderr.decode(errors="replace")[:160]!r}')
    try:
        payload = json.loads(stdout.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f'invalid JSON from supervised analysis: {exc}') from exc

    sig_dict = payload['unit_sig']
    unit_key = f"python::{sig_dict['name']}"
    reference_sha256 = compute_reference_sha256(
        source_sha256=source_sha256,
        interpreter_sha256=interpreter_sha256,
        runner_sha256=runner_sha256,
        unit_key=unit_key,
        sig_dict=sig_dict,
        max_slice_len=max_slice_len,
    )
    return {
        'source': source_path.name,
        'source_version': f'CPython {interpreter_version}',
        'interpreter_path': str(canonical_interpreter),
        'interpreter_sha256': interpreter_sha256,
        'runner_sha256': runner_sha256,
        'sha256': source_sha256,
        'unit': unit_key,
        'fn_name': sig_dict['name'],
        'signature': _format_sig_human(sig_dict),
        'unit_sig': sig_dict,
        'max_slice_len': max_slice_len,
        'body_literals': payload['body_literals'],
        'ast_fingerprint': payload['ast_fingerprint'],
        'reference_sha256': reference_sha256,
        'oracle': 'none',
    }


def _observe_one_batch(
    canonical_interpreter: Path,
    interpreter_version: str,
    script_path: Path,
    source_bytes: bytes,
    analysis: dict,
    batch_bytes: bytes,
    sig_str: str | None,
    timeout: float,
) -> bytes:
    frame = struct.pack('<I', len(source_bytes)) + source_bytes + batch_bytes
    cmd = [
        str(canonical_interpreter), '-I', '-S', '-B', str(script_path),
        '--internal-observe',
        str(canonical_interpreter),
        interpreter_version,
        analysis['sha256'],
        analysis['ast_fingerprint'],
        analysis['fn_name'],
        '' if sig_str is None else sig_str,
        str(analysis['max_slice_len']),
    ]
    rc, stdout, stderr = run_bounded_subprocess(
        cmd,
        input_bytes=frame,
        env={},
        timeout=timeout,
        max_stdout=MAX_STREAM_BYTES,
        max_stderr=MAX_STDERR_BYTES,
    )
    if rc != 0:
        msg = stderr.decode('utf-8', errors='replace').strip()
        raise ValueError(msg or f'isolated Python observation failed with exit {rc}')
    if stderr:
        raise ValueError(f'unexpected stderr from isolated Python runner: {stderr.decode(errors="replace")[:160]!r}')
    return stdout


def observe_wire_batches(
    canonical_interpreter: Path,
    interpreter_version: str,
    source_bytes: bytes,
    analysis: dict,
    batches_bytes: list[bytes],
    sig_str: str | None,
    *,
    deadline: float | None = None,
) -> list[bytes]:
    """Double-observe wire-v1 batches in two fresh isolated children and verify output decoding."""
    if hashlib.sha256(source_bytes).hexdigest() != analysis['sha256']:
        raise ValueError('source digest mismatch before observation')
    _, cur_interp_digest = check_trusted_executable(canonical_interpreter, 'python interpreter')
    if cur_interp_digest != analysis['interpreter_sha256']:
        raise ValueError('python interpreter changed before observation')
    script_path, cur_runner_digest = _runner_script_path_and_digest()
    if cur_runner_digest != analysis['runner_sha256']:
        raise ValueError('python_pure runner changed before observation')

    sig_dict = analysis['unit_sig']
    max_slice_len = analysis['max_slice_len']
    outputs: list[bytes] = []
    for idx, batch in enumerate(batches_bytes):
        in_records = split_wire_input_records(sig_dict, max_slice_len, batch)
        t1 = 15.0 if deadline is None else min(15.0, deadline - monotonic())
        out1 = _observe_one_batch(
            canonical_interpreter, interpreter_version, script_path,
            source_bytes, analysis, batch, sig_str, t1,
        )
        t2 = 15.0 if deadline is None else min(15.0, deadline - monotonic())
        out2 = _observe_one_batch(
            canonical_interpreter, interpreter_version, script_path,
            source_bytes, analysis, batch, sig_str, t2,
        )
        if out1 != out2:
            raise ValueError(f'non-deterministic Python reference output on batch[{idx}]')
        decode_wire_outputs(sig_dict['ret'], out1, len(in_records))
        outputs.append(out1)
    return outputs


def _apply_child_rlimits() -> None:
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        _, hard_as = resource.getrlimit(resource.RLIMIT_AS)
        target_as = RLIMIT_AS_BYTES if hard_as == resource.RLIM_INFINITY else min(RLIMIT_AS_BYTES, hard_as)
        if target_as <= 0:
            raise ValueError('invalid RLIMIT_AS')
        resource.setrlimit(resource.RLIMIT_AS, (target_as, target_as))
        _, hard_cpu = resource.getrlimit(resource.RLIMIT_CPU)
        target_cpu = RLIMIT_CPU_SECS if hard_cpu == resource.RLIM_INFINITY else min(RLIMIT_CPU_SECS, hard_cpu)
        if target_cpu <= 0:
            raise ValueError('invalid RLIMIT_CPU')
        resource.setrlimit(resource.RLIMIT_CPU, (target_cpu, target_cpu))
    except Exception as exc:
        sys.stderr.write(f'failed to apply child rlimits: {exc}\n')
        sys.exit(2)


def _verify_child_interpreter(expected_interpreter: str, expected_version: str) -> None:
    if sys.implementation.name != 'cpython':
        raise ValueError('child is not CPython')
    actual_ver = f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}'
    if actual_ver != expected_version:
        raise ValueError(f'child CPython version {actual_ver} != expected {expected_version}')
    actual_exe = Path(sys.executable).resolve(strict=True)
    if actual_exe != Path(expected_interpreter):
        raise ValueError(f'child interpreter {actual_exe} != expected {expected_interpreter}')


def _child_main(argv: list[str]) -> int:
    _apply_child_rlimits()
    if len(argv) < 2:
        sys.stderr.write('missing internal mode\n')
        return 2
    mode = argv[1]
    try:
        if mode == '--internal-analyze':
            if len(argv) != 8:
                raise ValueError('bad --internal-analyze arguments')
            expected_interp, expected_ver, expected_sha, unit_name, sig_raw, max_slice_raw = argv[2:8]
            _verify_child_interpreter(expected_interp, expected_ver)
            source_bytes = sys.stdin.buffer.read(MAX_SOURCE_BYTES + 1)
            if len(source_bytes) > MAX_SOURCE_BYTES:
                raise ValueError(f'source exceeds {MAX_SOURCE_BYTES} byte limit')
            if hashlib.sha256(source_bytes).hexdigest() != expected_sha:
                raise ValueError('source digest mismatch in analyze child')
            sig_str = sig_raw if sig_raw else None
            max_slice_len = int(max_slice_raw)
            sig_dict, ast_fp, body_literals, _ = check_and_prepare_source(
                source_bytes, unit_name, sig_str, max_slice_len
            )
            payload = json.dumps({
                'unit_sig': sig_dict,
                'ast_fingerprint': ast_fp,
                'body_literals': body_literals,
            }, sort_keys=True)
            sys.stdout.write(payload)
            return 0

        if mode == '--internal-observe':
            if len(argv) != 9:
                raise ValueError('bad --internal-observe arguments')
            (
                expected_interp,
                expected_ver,
                expected_sha,
                expected_fp,
                fn_name,
                sig_raw,
                max_slice_raw,
            ) = argv[2:9]
            _verify_child_interpreter(expected_interp, expected_ver)
            hdr = sys.stdin.buffer.read(4)
            if len(hdr) != 4:
                raise ValueError('missing source length header in observe child')
            src_len = struct.unpack('<I', hdr)[0]
            if src_len == 0 or src_len > MAX_SOURCE_BYTES:
                raise ValueError(f'invalid source frame length: {src_len}')
            source_bytes = sys.stdin.buffer.read(src_len)
            if len(source_bytes) != src_len:
                raise ValueError('truncated source frame in observe child')
            if hashlib.sha256(source_bytes).hexdigest() != expected_sha:
                raise ValueError('source digest mismatch in observe child')
            batch_bytes = sys.stdin.buffer.read(MAX_STREAM_BYTES + 1)
            if len(batch_bytes) > MAX_STREAM_BYTES:
                raise ValueError(f'wire input exceeds {MAX_STREAM_BYTES} byte limit')

            sig_str = sig_raw if sig_raw else None
            max_slice_len = int(max_slice_raw)
            sig_dict, ast_fp, _, code_obj = check_and_prepare_source(
                source_bytes, fn_name, sig_str, max_slice_len
            )
            if ast_fp != expected_fp:
                raise ValueError('AST fingerprint mismatch in observe child')

            ns = {'__builtins__': SAFE_BUILTINS}
            exec(code_obj, ns, ns)
            target_fn = ns.get(fn_name)
            if not callable(target_fn):
                raise ValueError(f'compiled function {fn_name!r} missing')

            mv = memoryview(batch_bytes)
            pos = 0
            total = len(batch_bytes)
            out = bytearray()
            ret_dict = sig_dict['ret']
            while pos < total:
                call_args, pos = decode_wire_record(sig_dict, max_slice_len, mv, pos)
                val = target_fn(*call_args)
                enc = encode_wire_ret(ret_dict, val)
                if len(out) + len(enc) > MAX_STREAM_BYTES:
                    raise ValueError(f'wire output exceeds {MAX_STREAM_BYTES} byte limit')
                out.extend(enc)
            sys.stdout.buffer.write(out)
            return 0

        raise ValueError(f'unknown internal mode: {mode!r}')
    except (Exception, RecursionError, MemoryError) as exc:
        sys.stderr.write(f'{exc}\n')
        return 1


if __name__ == '__main__':
    sys.exit(_child_main(sys.argv))
