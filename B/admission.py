"""Single-provider reservation journal. All workers for that provider share this database."""
import sqlite3
from coincurve import PublicKey
from eth_utils import keccak, to_checksum_address
from exchange import voucher_digest


def validate_funding(slot, job, ceiling, signature, separator, state, expected_terms, now, margin):
    """Inputs include a trusted canonical slot read. Caller chooses an inclusion margin in seconds."""
    terms, buyer, deposit, paid, active_job, _, closed = state
    provider, meter, reader, deadline, rates = terms
    if closed or (provider, meter, reader, tuple(rates)) != expected_terms or deadline <= now + margin or margin < 0:
        raise ValueError("ineligible slot")
    if job == bytes(32) or active_job not in (bytes(32), job) or not paid < ceiling <= deposit:
        raise ValueError("invalid request or budget")
    half_order = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
    if (len(signature) != 65 or signature[-1] not in (27, 28)
            or not 0 < int.from_bytes(signature[32:64], "big") <= half_order):
        raise ValueError("invalid signature")
    digest = voucher_digest(separator, slot, job, ceiling)
    recovered = PublicKey.from_signature_and_message(signature[:64] + bytes([signature[-1] - 27]), digest, hasher=None)
    signer = to_checksum_address(keccak(recovered.format(compressed=False)[1:])[-20:])
    if signer != buyer:
        raise ValueError("wrong buyer")


class ReservationJournal:
    def __init__(self, db):
        self.db = sqlite3.connect(db, timeout=5, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS reservations(
                            slot BLOB PRIMARY KEY, job BLOB NOT NULL)""")

    def reserve(self, slot, job):
        """Call after validating the funded, finalized slot and signatures and before computing."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("INSERT OR IGNORE INTO reservations VALUES(?,?)", (slot, job))
            bound, = self.db.execute("SELECT job FROM reservations WHERE slot=?", (slot,)).fetchone()
            self.db.execute("COMMIT")
            return bound == job
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def close(self):
        self.db.close()
