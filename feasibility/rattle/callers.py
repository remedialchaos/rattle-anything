"""Conservative, read-only named-call hints for proposed changes. Never build authority."""
from collections import defaultdict
from pathlib import PurePosixPath
import re

from build_gate import require
from inventory import _mask


# Keep calls in macro arguments, but do not treat strings or comments as callers.
_FUNCTION = re.compile(r'\bfn\s+([A-Za-z_]\w*)\b')
_CALL = re.compile(r'\b([A-Za-z_]\w*)\s*\(')


def impact(files, audit, symbol, *, closed=False):
    """Over-approximate by final identifier. Never resolve a unique edge by guesswork."""
    packages = defaultdict(set)
    for target in audit['targets']:
        if target['name'] and target['rule'] in ('rattle_library', 'rattle_binary'):
            packages[PurePosixPath(target['path']).parent].add(target['name'])
    calls = defaultdict(set)
    definitions = defaultdict(set)
    for path, source in sorted(files.items()):
        if not path.endswith(('.rt', '.rs')):
            continue
        name = PurePosixPath(path)
        package = next((p for p in name.parents if p in packages), None)
        roots = packages[package] if package is not None else {path}
        try:
            text = _mask(source.decode(), False)
        except ValueError:
            continue  # Arbitrary inventories are always marked incomplete.
        functions = list(_FUNCTION.finditer(text))
        for i, fn in enumerate(functions):
            end = functions[i+1].start() if i+1 < len(functions) else len(text)
            references = set(_CALL.findall(text, fn.end(), end))
            for root in roots:
                caller = f'{root}::{fn[1]}'
                definitions[fn[1]].add(caller)
                for called in references:
                    calls[called].add(caller)
    leaf = symbol.split('::')[-1]
    require(symbol in definitions[leaf], 'unknown symbol, use TARGET::function')
    direct = calls[leaf] - {symbol}
    seen = {symbol} | direct
    pending = list(direct)
    while pending:
        caller = pending.pop()
        for parent in calls[caller.split('::')[-1]] - seen:
            pending.append(parent)
            seen.add(parent)
    return dict(symbol=symbol, direct=sorted(direct), transitive=sorted(seen - direct - {symbol}),
                incomplete=not closed, scope='recognized project' if closed else 'named hints only')
