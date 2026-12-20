"""Pinned local Bazel invocation and the fixed pilots' publication checks."""
from hashlib import file_digest
import json


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def strict(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), 'duplicate JSON key')
        return obj

    def invalid(_):
        raise ValueError('non-finite JSON number')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid)


def snapshot(root):
    result = {}
    for path in root.rglob('*'):
        rel = path.relative_to(root).as_posix()
        if rel in ('bazel-bin', 'bazel-out', 'bazel-external', 'bazel-testlogs'):
            require(path.is_symlink(), 'unexpected Bazel output directory')
            continue
        require(not path.is_symlink(), 'source link')
        if path.is_dir():
            continue
        require(path.is_file() and path.stat().st_nlink == 1, 'source alias or special file')
        if rel != 'MODULE.bazel.lock':
            result[rel] = path.read_bytes()
    return result


def digest(path):
    with path.open('rb') as f:
        return file_digest(f, 'sha256').hexdigest()


def executable(status, output, name, compiler):
    # Bazel can leave a matching pair of old files after a proof fails.
    require(status == 0, 'failed build')
    require(digest(output / 'external/rattle+/rattle') == compiler, 'different compiler')
    exe = output / name
    require(exe.with_suffix('.theorem').stat().st_size > 0, 'empty theorem')
    assumptions = exe.with_suffix('.verdict.axioms')
    require(not assumptions.exists() and not assumptions.is_symlink(), 'unexpected assumptions')
    image = exe.read_bytes()
    require(image and image == exe.with_suffix('.verdict').read_bytes(), 'verdict mismatch')
    return image


def invocation(label):
    return ['bazel', '--batch', '--host_jvm_args=-Xmx768m', '--host_jvm_args=-XX:ActiveProcessorCount=2',
           '--host_jvm_args=-XX:ThreadStackSize=1024', 'build', '--jobs=1', '--loading_phase_threads=2',
           '--noshow_progress', '--nokeep_going', '--sandbox_default_allow_network=false', label]
