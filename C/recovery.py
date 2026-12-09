"""Worker fencing and crash recovery experiment. One external durable ledger per request."""
from contextlib import closing, contextmanager
import hashlib
import os
import sqlite3

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class Refused(ValueError):
    """Operation conflicts with the latest committed state."""


def crypt(operation, key, data, context):
    cipher = AESGCM(key)
    if operation == "seal":
        nonce = os.urandom(12)
        return nonce + cipher.encrypt(nonce, data, context)
    return cipher.decrypt(data[:12], data[12:], context)


def context(request, seq):
    return b"recovery-v1\0" + request + seq.to_bytes(8, "big")


class Journal:
    """Stable witness, archive and escrow surrogate outside the worker snapshot."""

    def __init__(self, path):
        self.path = path

    @contextmanager
    def write(self):
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def open(self, cap, deadline):
        if cap <= 0 or deadline <= 0:
            raise ValueError("need positive cap and logical deadline")
        with self.write() as db:
            db.execute("""CREATE TABLE job (
                request BLOB, cap INTEGER, deadline INTEGER, epoch INTEGER,
                seq INTEGER, stopped INTEGER, paid INTEGER, refund INTEGER, closed INTEGER)""")
            db.execute("CREATE TABLE prefix(seq INTEGER PRIMARY KEY, blob BLOB, unlock BLOB)")
            request = os.urandom(32)
            db.execute("INSERT INTO job VALUES(?,?,?,0,0,0,0,0,0)", (request, cap, deadline))
            return request

    def state(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.row_factory = sqlite3.Row
            return dict(db.execute("SELECT * FROM job").fetchone())

    def migrate(self):
        # Assumes an authorized migration request to this external witness.
        with self.write() as db:
            if not db.execute("UPDATE job SET epoch=epoch+1 WHERE closed=0 AND stopped=0").rowcount:
                raise Refused("closed to production")
            return db.execute("SELECT epoch FROM job").fetchone()[0]

    def checkpoint(self, epoch, prev, now, buyer_key, chunk, *, fault=None):
        """One fixture token per byte. Each checkpoint holds the whole prefix for recovery."""
        if not chunk:
            raise Refused("empty chunk")
        with self.write() as db:
            request, cap, deadline, current, seq, stopped, _, _, closed = db.execute("SELECT * FROM job").fetchone()
            end = prev + len(chunk)
            if current != epoch or seq != prev or stopped or closed or now >= deadline or end > cap:
                raise Refused("stale, stopped, expired or over cap")
            prefix = b""
            if seq:
                blob, unlock = db.execute("SELECT blob,unlock FROM prefix WHERE seq=?", (seq,)).fetchone()
                prefix = self.decode(request, seq, buyer_key, blob, unlock)
            unlock = AESGCM.generate_key(256)
            aad = context(request, end)
            inner = crypt("seal", buyer_key, prefix + chunk, aad)
            blob = crypt("seal", unlock, inner, aad)
            db.execute("INSERT INTO prefix VALUES(?,?,?)", (end, blob, unlock))
            if fault:
                fault()
            db.execute("UPDATE job SET seq=?", (end,))
            return end

    def cancel(self):
        with self.write() as db:
            db.execute("UPDATE job SET stopped=1")
            return db.execute("SELECT seq FROM job").fetchone()[0]

    def claim(self, now):
        # In this experiment a keeper is already authorized to present all durable checkpoints.
        with self.write() as db:
            seq, paid, deadline, closed = db.execute("SELECT seq,paid,deadline,closed FROM job").fetchone()
            if closed or now >= deadline:
                raise Refused("claim window closed")
            db.execute("UPDATE job SET paid=seq")
            return seq - paid

    def timeout(self, now):
        with self.write() as db:
            if not db.execute("UPDATE job SET closed=1,stopped=1,refund=cap-paid WHERE deadline<=?", (now,)).rowcount:
                raise Refused("claim window remains open")

    def transcript(self, seq):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN")
            request, paid = db.execute("SELECT request,paid FROM job").fetchone()
            if seq <= 0 or seq > paid:
                raise Refused("no funded recovery point")
            item = db.execute("SELECT blob,unlock FROM prefix WHERE seq=?", (seq,)).fetchone()
            if item is None:
                raise Refused("unknown checkpoint")
            blob, unlock = item
            return dict(request=request.hex(), seq=seq, ciphertext=blob.hex(),
                        release=unlock.hex(), digest=hashlib.sha256(blob).hexdigest())

    @staticmethod
    def decode(request, seq, buyer_key, blob, unlock):
        aad = context(request, seq)
        return crypt("open", buyer_key, crypt("open", unlock, blob, aad), aad)
