"""Local-only end-to-end recovery, fork replacement, and gas measurements."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import platform
import secrets
import socket
import subprocess
from tempfile import TemporaryDirectory
import time

from eth_utils import keccak, to_checksum_address
from nacl.exceptions import CryptoError
from web3 import Web3
from web3.logs import DISCARD

from admission import ReservationJournal, validate_funding
from exchange import (PrivateKey, SigningKey, checkpoint, domain, request_id, sign, unseal, voucher_digest)

HERE = Path(__file__).resolve().parent


@contextmanager
def local_chain():
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    command = ["anvil", "--host", "127.0.0.1", "--port", str(port), "--hardfork", "cancun",
               "--chain-id", "31337", "--mnemonic-random", "12", "--no-cors", "--silent"]
    proc = subprocess.Popen(command, stdout=subprocess.DEVNULL)
    try:
        rpc = Web3(Web3.HTTPProvider(f"http://127.0.0.1:{port}", request_kwargs={"timeout": 5}))
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("local Anvil failed to start")
            if rpc.is_connected():
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("local Anvil unavailable")
        assert rpc.eth.chain_id == 31337
        yield rpc
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=5)


def address(key):
    return to_checksum_address(keccak(key.public_key.format(compressed=False)[1:])[-20:])


def deploy(w3, name, *args):
    data = json.loads((HERE / "out" / f"{name}.sol" / f"{name}.json").read_text())
    factory = w3.eth.contract(abi=data["abi"], bytecode=data["bytecode"]["object"])
    txn = factory.constructor(*args).transact({"from": w3.eth.accounts[0]})
    receipt = w3.eth.wait_for_transaction_receipt(txn)
    assert receipt.status == 1
    return w3.eth.contract(address=receipt.contractAddress, abi=data["abi"])


class Experiment:
    def __init__(self, w3, initial_balance=1_000_000):
        self.w3 = w3
        self.token = deploy(w3, "MockUSDC")
        self.escrow = deploy(w3, "DeliveryEscrow", self.token.address)
        self.separator = domain(w3.eth.chain_id, self.escrow.address)
        assert self.separator == self.escrow.functions.domainSeparator().call()
        self.wallet, self.meter = SigningKey(), SigningKey()
        self.reader = PrivateKey.generate()
        self.buyer = address(self.wallet)
        self.provider, self.relay = w3.eth.accounts[:2]
        self.job = request_id(secrets.token_bytes(32), b"mock-manifest-v1", b"private fixture prompt")
        w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction(
            {"from": self.provider, "to": self.buyer, "value": 10 ** 18}))
        self.send(self.token.functions.mint(self.buyer, initial_balance), self.provider)
        self.send(self.token.functions.approve(self.escrow.address, initial_balance), self.buyer)

    def send(self, function, sender, ok=True):
        # Explicit gas also permits measuring a mined, rejected claim.
        args = {"from": sender, "gas": 6_000_000}
        if sender == self.buyer:
            args["nonce"] = self.w3.eth.get_transaction_count(sender)
            payload = function.build_transaction(args)
            raw = self.w3.eth.account.sign_transaction(payload, self.wallet.secret).raw_transaction
            tx = self.w3.eth.send_raw_transaction(raw)
        else:
            tx = function.transact(args)
        receipt = self.w3.eth.wait_for_transaction_receipt(tx)
        assert receipt.status == int(ok), (function.fn_name, receipt.status)
        return receipt

    def rpc(self, method, params=None):
        response = self.w3.provider.make_request(method, params or [])
        return response["result"]

    def fund(self):
        salt = secrets.token_bytes(32)
        end = self.w3.eth.get_block("latest").timestamp + 3600
        terms = (self.provider, address(self.meter), bytes(self.reader.public_key), end, (3,1,2,4))
        slot = self.escrow.functions.slotFor(self.buyer, salt, terms, 1_500).call()
        tx = self.send(self.escrow.functions.open(salt, terms, 1_500), self.buyer)
        return slot, tx.gasUsed

    def authorize(self, slot, ceiling=1_200):
        return sign(self.wallet, voucher_digest(self.separator, slot, self.job, ceiling))

    def make_claim(self, slot, plaintext, counters=(100,100,200,50), terminal=True, voucher=None):
        # 3*100 + 1*100 + 2*200 + 4*50 = 1,000 micro-USDC. Voucher ceiling 1,200.
        ceiling = 1_200
        r, encrypted, release = checkpoint(slot, self.job, self.reader.public_key, plaintext, counters, terminal)
        vd = voucher_digest(self.separator, slot, self.job, ceiling)
        rd = r.digest(self.separator, slot)
        assert vd == self.escrow.functions.voucherDigest(slot, self.job, ceiling).call()
        assert rd == self.escrow.functions.receiptDigest(slot, r.as_tuple()).call()
        if voucher is None:
            voucher = self.authorize(slot, ceiling)
        return [slot, ceiling, voucher, r.as_tuple(), sign(self.meter, rd), encrypted, release]

    def recover(self, slot, tx_id, expected):
        tx = self.w3.eth.get_transaction(tx_id)
        receipt = self.w3.eth.get_transaction_receipt(tx_id)
        assert receipt.status == 1 and tx.to == self.escrow.address
        delivered = self.escrow.events.Delivered().process_receipt(receipt, errors=DISCARD)
        assert len(delivered) == 1
        _, fields = self.escrow.decode_function_input(tx.input)
        event = delivered[0]["args"]
        assert fields["id"] == slot == event["slot"]
        assert self.job == event["job"] and event["packageHash"] == keccak(fields["encrypted"])
        read = unseal(slot, self.job, self.reader, fields["encrypted"], fields["release"])
        assert read == expected and expected not in bytes(tx.input)
        try:
            unseal(slot, self.job, PrivateKey.generate(), fields["encrypted"], fields["release"])
        except CryptoError:
            pass
        else:
            raise AssertionError("observer could open package")
        return len(bytes(tx.input))

    def recover_latest(self, slot, expected):
        events = self.escrow.events.Delivered().get_logs(from_block=0, argument_filters={"slot": slot})
        assert events
        return self.recover(slot, events[-1]["transactionHash"], expected)

    def end_to_end(self, journal):
        slot, open_gas = self.fund()
        voucher = self.authorize(slot)
        # This local chain has synthetic instant blocks. Real admission needs a finalized read.
        state = self.escrow.functions.state(slot).call()
        expected = (self.provider, address(self.meter), bytes(self.reader.public_key), (3,1,2,4))
        validate_funding(slot, self.job, 1_200, voucher, self.separator, state, expected,
                         self.w3.eth.get_block("latest").timestamp, margin=30)
        assert journal.reserve(slot, self.job)
        prefix = b"private partial result"
        content = prefix + b" and the rest of the private result"
        start = self.make_claim(slot, prefix, (100,100,5,0), False, voucher=voucher)
        txn = self.send(self.escrow.functions.claim(*start), self.relay)
        self.recover(slot, txn.transactionHash, prefix)
        assert self.escrow.functions.credit(self.provider).call() == 410
        args = self.make_claim(slot, content, voucher=voucher)
        wrong_key = args[:-1] + [bytes(32)]
        bad = self.send(self.escrow.functions.claim(*wrong_key), self.relay, ok=False)
        assert self.escrow.functions.credit(self.provider).call() == 410
        snap = self.rpc("evm_snapshot")
        first = self.send(self.escrow.functions.claim(*args), self.relay)
        assert self.escrow.functions.credit(self.provider).call() == 1_000
        assert self.rpc("evm_revert", [snap])
        assert self.escrow.functions.credit(self.provider).call() == 410
        # Model a canonical replacement with a differently timestamped block.
        self.rpc("evm_increaseTime", [10])
        self.rpc("evm_mine")
        second = self.send(self.escrow.functions.claim(*args), self.relay)
        assert first.blockHash != second.blockHash
        self.recover_latest(slot, content)
        assert self.escrow.functions.credit(self.provider).call() == 1_000
        assert self.escrow.functions.credit(self.buyer).call() == 500
        self.send(self.escrow.functions.claim(*args), self.relay, ok=False)
        withdrawn = self.send(self.escrow.functions.withdraw(), self.provider)
        self.send(self.escrow.functions.withdraw(), self.buyer)
        assert self.token.functions.balanceOf(self.provider).call() == 1_000
        assert self.token.functions.balanceOf(self.buyer).call() == 999_000
        return dict(open_gas=open_gas, invalid_release_gas=bad.gasUsed, withdraw_gas=withdrawn.gasUsed,
                    cumulative_microunits=[410, 1000], total_paid=1000, authorized=1200,
                    deposit=1500, returned=500, replacement_block_verified=True,
                    recovered_by_slot_without_provider=True, buyer_vouchers_issued=1)

    def gas_table(self):
        rows = []
        for size in (64, 1024, 4096, 16_384, 32_564):
            snap = self.rpc("evm_snapshot")
            slot, _ = self.fund()
            content = secrets.token_bytes(size)
            args = self.make_claim(slot, content)
            tx = self.send(self.escrow.functions.claim(*args), self.relay)
            calldata_size = self.recover(slot, tx.transactionHash, content)
            rows.append(dict(plaintext_bytes=size, package_bytes=len(args[-2]),
                             calldata_bytes=calldata_size, first_final_claim_gas=tx.gasUsed))
            assert self.rpc("evm_revert", [snap])
        return rows

    def abandoned_slot(self):
        slot, _ = self.fund()
        self.rpc("evm_increaseTime", [3601])
        self.rpc("evm_mine")
        expiry = self.send(self.escrow.functions.expire(slot), self.relay)
        assert self.escrow.functions.credit(self.buyer).call() == 1500
        self.send(self.escrow.functions.withdraw(), self.buyer)
        return expiry.gasUsed

    def orphan_funding(self):
        before_deposit = self.rpc("evm_snapshot")
        slot, _ = self.fund()
        assert self.escrow.functions.state(slot).call()[2] == 1500
        assert self.rpc("evm_revert", [before_deposit])
        assert self.escrow.functions.state(slot).call()[2] == 0
        return True


def storage_trials():
    """Three local directories model independent stores, not real independent operators."""
    slot, job = secrets.token_bytes(32), secrets.token_bytes(32)
    reader, plain = PrivateKey.generate(), secrets.token_bytes(4096)
    rec, payload, release = checkpoint(slot, job, reader.public_key, plain, (0,0,128,0), True)
    report = {}
    with TemporaryDirectory() as td:
        roots = [Path(td) / str(i) for i in range(3)]
        for root in roots:
            root.mkdir()
        for label, replicas in [("single", 1), ("replicated", 3)]:
            paths = [r / rec.package_hash.hex() for r in roots[:replicas]]
            begin = time.perf_counter_ns()
            for p in paths:
                p.write_bytes(payload)
            write_us = (time.perf_counter_ns() - begin) / 1000
            paths[0].unlink()  # simulate the original storage operator going offline
            begin = time.perf_counter_ns()
            recovered = None
            for p in paths:
                if p.exists() and keccak(blob := p.read_bytes()) == rec.package_hash:
                    recovered = unseal(slot, job, reader, blob, release)
                    break
            report[label] = dict(copies=replicas, ciphertext_bytes_written=len(payload) * replicas,
                                 write_us=round(write_us, 1), recovery_us=round((time.perf_counter_ns()-begin)/1000, 1),
                                 recovered_after_first_loss=(recovered == plain))
            assert (recovered == plain) == (replicas > 1)
            for p in paths:
                p.unlink(missing_ok=True)
            assert not any(p.exists() for p in paths)
            report[label]["recoverable_from_storage_after_all_lost"] = False
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    with local_chain() as w3, TemporaryDirectory() as temp:
        e = Experiment(w3)
        journal = ReservationJournal(Path(temp) / "provider.sqlite")
        try:
            end = e.end_to_end(journal)
        finally:
            journal.close()
        sizes = e.gas_table()
        orphaned = e.orphan_funding()
        expiry = e.abandoned_slot()
        estimate = sizes[1]["first_final_claim_gas"] + end["withdraw_gas"]
        # Explicit scenarios, no network fee or exchange-rate feed.
        economics = [{"assumed_gwei": rate, "assumed_usd_per_eth": 2000,
                      "claim_plus_withdraw_usd": round(estimate * rate * 1e-9 * 2000, 6),
                      "multiple_of_0.001_usd": round(estimate * rate * 1e-9 * 2000 / 0.001, 3)}
                     for rate in (0.001, 0.01, 1, 20)]
        result = {"chain": w3.client_version, "hardfork": "cancun", "python": platform.python_version(),
                  "cpu": platform.machine(), "e2e": end, "gas": sizes, "expired_unused_slot_gas": expiry,
                  "orphaned_funding_removed": orphaned, "storage": storage_trials(),
                  "dispute_cost_scenarios": economics}
        output = json.dumps(result, indent=2)
        if args.out:
            args.out.write_text(output + "\n")
        print(output)


if __name__ == "__main__":
    main()
