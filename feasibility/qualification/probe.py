"""Run separately as each real proposer/build principal. No payload reads or writes."""
import argparse
import json
import os
from pathlib import Path

from checks import require


def probe(config):
    uid = os.geteuid()
    require(uid != 0 and uid == config['uid'], 'wrong probe identity')
    for name in ('approval', 'verifier', 'cache', 'receipt', 'seed', 'credentials'):
        path = Path(config[name])
        require(path.is_absolute() and path.resolve(strict=True) == path, 'missing or indirect object')
        # Deployment supplies real objects, or same-ACL canaries for private files.
        # Include replacement through directory entries and chmod by an owner.
        for node in (path, *path.parents):
            require(node.stat().st_uid != uid and not os.access(node, os.W_OK, effective_ids=True),
                    f'{name}: owner or writable ancestor')
        if name in ('seed', 'credentials'):
            require(not os.access(path, os.R_OK, effective_ids=True), f'{name}: readable')
        if path.is_dir():
            def fail(error):
                raise error
            for directory, dirs, files in os.walk(path, onerror=fail):
                for child in dirs + files:
                    item = Path(directory) / child
                    require(not item.is_symlink() and item.stat().st_uid != uid and
                            not os.access(item, os.W_OK, effective_ids=True), f'{name}: mutable child')
    return dict(uid=uid, groups=os.getgroups(), access='denied', promotion='blocked')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('config', type=Path)
    print(json.dumps(probe(json.loads(parser.parse_args().config.read_bytes()))))
