"""Operator-side state. Database and pinned keys must be outside all build mounts."""
from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import time

from checks import check_m1, digest, require


class Ledger:
    """Retain signed summaries and batch tombstones, never private cases or seeds."""
    def __init__(self, path, reviewer, operator):
        self.path = path
        self.keys = reviewer, operator
        with self.transaction() as db:
            db.execute('CREATE TABLE IF NOT EXISTS attempts (id TEXT PRIMARY KEY, release TEXT, evidence BLOB)')
            db.execute('CREATE TABLE IF NOT EXISTS revoked (hash TEXT PRIMARY KEY)')
            db.execute('CREATE TABLE IF NOT EXISTS retired (batch TEXT PRIMARY KEY, attempt TEXT)')

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path)
        try:
            with db:
                db.execute('BEGIN IMMEDIATE')
                yield db
        finally:
            db.close()

    def start(self, manifest):
        attempt = secrets.token_hex(32)
        with self.transaction() as db:
            db.execute('INSERT INTO attempts VALUES (?, ?, NULL)', (attempt, digest(manifest)))
        return attempt

    def revoke(self, raw):
        with self.transaction() as db:
            db.execute('INSERT OR IGNORE INTO revoked VALUES (?)', (digest(raw),))

    @staticmethod
    def current(db, manifest):
        row = db.execute('SELECT id,release,evidence FROM attempts ORDER BY rowid DESC LIMIT 1').fetchone()
        require(row and row[1] == digest(manifest), 'no matching attempt')
        return row[0], row[2]

    def verify(self, db, manifest, attempt, evidence):
        revoked = {row[0] for row in db.execute('SELECT hash FROM revoked')}
        with TemporaryDirectory() as folder:
            envelopes = []
            for i, (data, signature) in enumerate(json.loads(evidence)):
                path = Path(folder) / str(i)
                path.write_bytes(bytes.fromhex(signature))
                envelopes.append((bytes.fromhex(data), path))
            check_m1(manifest, attempt, int(time.time()), revoked, *self.keys, *envelopes)
            return json.loads(envelopes[1][0])

    def publish(self, manifest, approval, receipt):
        evidence = json.dumps([(data.hex(), Path(sig).read_bytes().hex())
                               for data, sig in (approval, receipt)])
        with self.transaction() as db:
            attempt, old = self.current(db, manifest)
            require(old is None, 'already finalized')
            doc = self.verify(db, manifest, attempt, evidence)
            for run in doc['runs']:
                db.execute('INSERT INTO retired VALUES (?, ?)', (run['retired_batch'], attempt))
            db.execute('UPDATE attempts SET evidence=? WHERE id=?', (evidence, attempt))

    def read(self, manifest):
        with self.transaction() as db:
            attempt, evidence = self.current(db, manifest)
            require(evidence is not None, 'incomplete')
            return self.verify(db, manifest, attempt, evidence)
