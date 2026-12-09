"""Off-chain voucher issuance, durable provider outbox and canonical-chain recovery."""
from dataclasses import dataclass
from pathlib import Path
import sqlite3
import sys

from coincurve import PublicKey
from eth_abi import encode
from eth_utils import keccak, to_checksum_address
from web3.logs import DISCARD

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "B"))
from exchange import DOMAIN, request_id, seal, sign, typed, unseal

VOUCHER = keccak(text="JobVoucher(bytes32 channel,bytes32 job,uint128 ceiling,uint64 validUntil)")
RECEIPT = keccak(text="FinalReceipt(bytes32 channel,bytes32 job,uint32 uncached,uint32 cached,uint32 visible,uint32 reasoning,bytes32 packageHash,bytes32 releaseHash)")
HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
ZERO = "0x0000000000000000000000000000000000000000"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def address(public):
    return to_checksum_address(keccak(public.format(compressed=False)[1:])[-20:])


@dataclass(frozen=True)
class Voucher:
    channel: bytes
    job: bytes
    ceiling: int
    valid_until: int

    def digest(self, separator):
        return typed(separator, ["bytes32", "bytes32", "bytes32", "uint128", "uint64"],
                     [VOUCHER, self.channel, self.job, self.ceiling, self.valid_until])

    def check_signature(self, separator, signature, buyer):
        require(len(signature) == 65 and signature[-1] in (27, 28)
                and 0 < int.from_bytes(signature[32:64], "big") <= HALF_ORDER, "malformed voucher signature")
        compact = signature[:64] + bytes([signature[-1] - 27])
        recovered = PublicKey.from_signature_and_message(compact, self.digest(separator), hasher=None)
        require(address(recovered) == buyer, "voucher signer differs from funded buyer")


class Observer:
    def __init__(self, w3, contract, *, confirmations=None):
        require(confirmations is None or confirmations > 0, "confirmation depth must be positive")
        self.w3 = w3
        self.contract = contract
        self.confirmations = confirmations
        self.separator = keccak(encode(["bytes32", "bytes32", "bytes32", "uint256", "address"],
            [DOMAIN, keccak(text="BilateralChannel"), keccak(text="1"), w3.eth.chain_id, contract.address]))
        require(self.separator == contract.functions.domainSeparator().call(), "contract domain mismatch")

    def block(self):
        if self.confirmations is None:
            return self.w3.eth.get_block("finalized")
        head = self.w3.eth.block_number
        require(head >= self.confirmations, "chain has insufficient block depth")
        return self.w3.eth.get_block(head - self.confirmations)

    def canonical(self, block):
        require(self.w3.eth.get_block(block.number).hash == block.hash, "anchor changed during confirmed read")

    def snapshot(self, channel, job):
        anchor = self.block()
        get = self.contract.functions
        channel_state = get.state(channel).call(block_identifier=anchor.number)
        terms, buyer, deposited, spent, closed = channel_state
        paid = get.paidJob(channel, job).call(block_identifier=anchor.number)
        self.canonical(anchor)
        return terms, buyer, deposited, spent, closed, paid, anchor.timestamp

    def admissible(self, voucher, margin):
        terms, buyer, deposited, spent, closed, paid, _ = self.snapshot(voucher.channel, voucher.job)
        now = self.w3.eth.get_block("latest").timestamp
        require(buyer != ZERO and not closed and not paid, "missing confirmed funding, closed channel, or paid job")
        require(len(voucher.job) == 32 and voucher.job != bytes(32)
                and 0 < voucher.ceiling <= deposited - spent, "job or capacity bound")
        require(margin >= 0 and now + margin < voucher.valid_until <= terms[3], "claim window too short")
        return terms, buyer, deposited - spent

    def recover(self, channel, job, reader):
        anchor = self.block()
        events = self.contract.events.Delivered().get_logs(from_block=0, to_block=anchor.number,
                                                            argument_filters={"channel": channel, "job": job})
        require(len(events) == 1, "confirmed delivery not found or ambiguous")
        event = events[0]
        tx = self.w3.eth.get_transaction(event.transactionHash)
        mined = self.w3.eth.get_transaction_receipt(event.transactionHash)
        valid_events = self.contract.events.Delivered().process_receipt(mined, errors=DISCARD)
        require(tx.to == self.contract.address and mined.status == 1 and len(valid_events) == 1
                and mined.blockHash == event.blockHash, "missing canonical claim receipt")
        fn, args = self.contract.decode_function_input(tx.input)
        require(fn.fn_name == "claim" and args["channel"] == channel
                and keccak(args["encrypted"]) == event.args.packageHash, "invalid recorded delivery")
        terms, _, _, _, _, paid, _ = self.snapshot(channel, job)
        require(paid and terms[2] == bytes(reader.public_key), "job or recipient mismatch")
        self.canonical(anchor)
        return unseal(channel, job, reader, args["encrypted"], args["release"]), event.args.amount, tx


class Journal:
    """Use one shared local database per wallet or provider across all of its workers."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS jobs (
                domain BLOB NOT NULL, buyer TEXT NOT NULL, channel BLOB NOT NULL, job BLOB NOT NULL,
                ceiling TEXT NOT NULL, valid_until INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending', 'settled', 'expired')), delivery BLOB,
                PRIMARY KEY(domain, buyer, channel, job)
            );
            CREATE INDEX IF NOT EXISTS pending_by_channel ON jobs(domain, buyer, channel)
                WHERE status = 'pending';
        """)

    def enforce_wallet_uniqueness(self):
        self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS wallet_job ON jobs(domain, buyer, job)")

    def reservation(self, observer, voucher, margin, validate):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            terms, buyer, available = observer.admissible(voucher, margin)
            validate(terms, buyer)
            rows = self.db.execute(
                "SELECT ceiling FROM jobs WHERE domain = ? AND buyer = ? AND channel = ? AND status = 'pending'",
                (observer.separator, buyer, voucher.channel),
            )
            require(voucher.ceiling + sum(int(row[0]) for row in rows) <= available,
                    "simultaneous voucher ceilings exceed confirmed capacity")
            self.db.execute("INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, 'pending', NULL)",
                (observer.separator, buyer, voucher.channel, voucher.job, str(voucher.ceiling), voucher.valid_until))
            self.db.execute("COMMIT")
            return terms, buyer
        except sqlite3.IntegrityError as error:
            self.db.execute("ROLLBACK")
            raise ValueError("duplicate job authorization") from error
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def save(self, separator, buyer, voucher, calldata):
        cursor = self.db.execute(
            """UPDATE jobs SET delivery = ? WHERE domain = ? AND buyer = ? AND channel = ? AND job = ?
                AND ceiling = ? AND valid_until = ? AND status = 'pending' AND delivery IS NULL""",
            (calldata, separator, buyer, voucher.channel, voucher.job, str(voucher.ceiling), voucher.valid_until),
        )
        require(cursor.rowcount == 1, "missing reservation or delivery already sealed")

    def outbox(self, separator, buyer, channel, job):
        row = self.db.execute("SELECT delivery FROM jobs WHERE domain = ? AND buyer = ? AND channel = ? AND job = ?",
                              (separator, buyer, channel, job)).fetchone()
        require(row and row[0], "no durable envelope")
        return row[0]

    def reconcile(self, observer, buyer, voucher):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            _, chain_buyer, _, _, _, paid, confirmed_time = observer.snapshot(voucher.channel, voucher.job)
            require(chain_buyer == buyer, "channel buyer changed or funding was orphaned")
            status = "settled" if paid else "expired" if confirmed_time >= voucher.valid_until else "pending"
            self.db.execute(
                """UPDATE jobs SET status = ? WHERE domain = ? AND buyer = ? AND channel = ? AND job = ?
                    AND ceiling = ? AND valid_until = ? AND status = 'pending'""",
                (status, observer.separator, buyer, voucher.channel, voucher.job, str(voucher.ceiling), voucher.valid_until),
            )
            self.db.execute("COMMIT")
            return status
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Wallet:
    def __init__(self, observer, journal, signer, reader):
        self.observer = observer
        self.journal = journal
        self.signer = signer
        self.reader = reader
        self.buyer = address(signer.public_key)
        journal.enforce_wallet_uniqueness()

    def issue(self, voucher, expected_terms, margin=30):
        def validate(terms, buyer):
            require(terms == expected_terms and buyer == self.buyer and terms[2] == bytes(self.reader.public_key),
                    "wallet enrollment mismatch")

        self.journal.reservation(self.observer, voucher, margin, validate)
        return sign(self.signer, voucher.digest(self.observer.separator))


class Provider:
    def __init__(self, observer, journal, beneficiary, signer, rates):
        self.observer = observer
        self.journal = journal
        self.beneficiary = beneficiary
        self.signer = signer
        self.rates = tuple(rates)

    def admit(self, voucher, authorization, margin=30):
        def validate(terms, buyer):
            require((terms[0], terms[1], tuple(terms[4])) == (self.beneficiary, address(self.signer.public_key), self.rates),
                    "provider enrollment mismatch")
            voucher.check_signature(self.observer.separator, authorization, buyer)

        terms, buyer = self.journal.reservation(self.observer, voucher, margin, validate)
        return buyer, terms[2]

    def prepare(self, voucher, authorization, enrollment, plaintext, counts):
        from nacl.public import PublicKey as ReaderKey

        buyer, reader = enrollment
        require(len(counts) == 4 and all(type(count) is int and 0 <= count < 2**32 for count in counts),
                "invalid counter vector")
        require(0 < self.billed(counts) <= voucher.ceiling, "usage exceeds cap")
        package, release = seal(voucher.channel, voucher.job, ReaderKey(reader), plaintext)
        package_hash, release_hash = keccak(package), keccak(release)
        receipt = (voucher.job, counts, package_hash, release_hash)
        receipt_digest = typed(self.observer.separator,
            ["bytes32"] * 3 + ["uint32"] * 4 + ["bytes32"] * 2,
            [RECEIPT, voucher.channel, voucher.job, *counts, package_hash, release_hash])
        contract = self.observer.contract
        require(receipt_digest == contract.functions.receiptDigest(voucher.channel, receipt).call(),
                "receipt type does not match contract")
        witness = sign(self.signer, receipt_digest)
        args = [voucher.channel, voucher.ceiling, voucher.valid_until, authorization, receipt, witness, package, release]
        calldata = bytes.fromhex(contract.encode_abi("claim", args=args)[2:])
        self.journal.save(self.observer.separator, buyer, voucher, calldata)

    def billed(self, counts):
        return sum(rate * count for rate, count in zip(self.rates, counts))
