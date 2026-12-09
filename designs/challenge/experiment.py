"""Measure completed claims, challenged claims and missing-party traces on ephemeral Anvil."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "B"))
from eth_utils import keccak
from nacl.exceptions import CryptoError
from exchange import PrivateKey, SigningKey, checkpoint, sign, voucher_digest
from local_evm import address, local_chain
from keeper import archived, inspect_offer, offered, retrieve


def deploy(w3, name, *args):
    artifact = json.loads((HERE / "out" / (name+".sol") / (name+".json")).read_text())
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
    tx = factory.constructor(*args).transact({"from": w3.eth.accounts[0]})
    rcpt = w3.eth.wait_for_transaction_receipt(tx)
    assert rcpt.status == 1
    return w3.eth.contract(address=rcpt.contractAddress, abi=artifact["abi"])


class Run:
    def __init__(self, w3, case):
        self.w3 = w3
        self.case = case
        self.token = deploy(w3, "MockUSDC")
        self.escrow = deploy(w3, "ChallengeEscrow", self.token.address)
        self.providers = w3.eth.accounts[:case["providers"]]
        self.keeper, self.relay = w3.eth.accounts[5:7]
        self.reader, self.wallet, self.meter = PrivateKey.generate(), SigningKey(), SigningKey()
        self.buyer = address(self.wallet)
        self.rows = []
        self.setup = []
        # Ephemeral wallet gas and test-token minting are bootstrap, as in the B comparator.
        gas_tx = w3.eth.send_transaction({"from": self.providers[0], "to": self.buyer, "value": 10**18})
        self.record(w3.eth.wait_for_transaction_receipt(gas_tx), "native fee funding", False)
        maximum = case["reserve_per_job"] * case["jobs"]
        for owner, funds in ((self.buyer, maximum), (self.keeper, 250)):
            self.send(self.token.functions.mint(owner, funds), self.providers[0], "mock mint", counted=False)
            self.send(self.token.functions.approve(self.escrow.address, funds), owner, "token allowance", counted=False)

    def record(self, rcpt, name, counted):
        tx = self.w3.eth.get_transaction(rcpt.transactionHash)
        row = dict(action=name, gas=rcpt.gasUsed, calldata=len(tx.input),
                   fee_wei=rcpt.gasUsed * rcpt.effectiveGasPrice, status=rcpt.status)
        (self.rows if counted else self.setup).append(row)

    def send(self, fn, who, label, *, ok=True, counted=True):
        options = {"from": who, "gas": 8_000_000}
        if who == self.buyer:
            options["nonce"] = self.w3.eth.get_transaction_count(who)
            raw = self.w3.eth.account.sign_transaction(fn.build_transaction(options), self.wallet.secret)
            tx = self.w3.eth.send_raw_transaction(raw.raw_transaction)
        else:
            tx = fn.transact(options)
        receipt = self.w3.eth.wait_for_transaction_receipt(tx)
        self.record(receipt, label, counted)
        assert bool(receipt.status) == ok, (label, receipt.status)

    def advance(self, seconds):
        result = self.w3.provider.make_request("evm_increaseTime", [seconds])
        assert "result" in result
        assert "result" in self.w3.provider.make_request("evm_mine", [])

    def scenario(self, mode, directory):
        cfg, e = self.case, self.escrow
        archive, mirror = directory / "buyer-archive", directory / "publisher-mirror"
        archive.mkdir()
        mirror.mkdir()
        per_provider, remainder = divmod(cfg["jobs"], len(self.providers))
        assert not remainder and cfg["checkpoints_per_job"] == 1
        end = self.w3.eth.get_block("latest").timestamp + 3 * 86400
        sep = e.functions.separator().call()
        lanes, slots, expected = [], [], {}
        for p, provider in enumerate(self.providers):
            salt = secrets.token_bytes(32)
            terms = (provider, address(self.meter), bytes(self.reader.public_key), cfg["rates"], end,
                     per_provider, cfg["reserve_per_job"])
            lane = e.functions.laneId(self.buyer, salt, terms).call()
            lanes.append(lane)
            self.send(e.functions.open(salt, terms), self.buyer, "fund lane")
            proposals = []
            for index in range(per_provider):
                slot = e.functions.slotId(lane, index).call()
                slots.append(slot)
                job = keccak(text=f"public-challenge-fixture-{p}-{index}")
                data = hashlib.shake_256(job).digest(cfg["response_bytes_per_job"])
                expected[slot] = data
                if mode == "provider_stall" and slot == slots[0]:
                    continue
                receipt, payload, release = checkpoint(slot, job, self.reader.public_key, data,
                                                       tuple(cfg["counters"]), True)
                short = sign(self.wallet, voucher_digest(sep, slot, job, cfg["ceiling_per_job"]))
                witness = sign(self.meter, receipt.digest(sep, slot))
                args = (index, job, cfg["ceiling_per_job"], cfg["counters"], receipt.package_hash,
                        release, short, witness)
                digests = e.functions.digests(slot, args).call()
                assert digests == [voucher_digest(sep, slot, job, cfg["ceiling_per_job"]), receipt.digest(sep, slot)]
                (archive / receipt.package_hash.hex()).write_bytes(payload)
                (mirror / receipt.package_hash.hex()).write_bytes(payload)
                proposals.append(args)
            self.send(e.functions.propose(lane, proposals), self.relay, "commit terminal offers")

        special = slots[0]
        if mode in ("forced_publication", "unanswered", "offline_no_keeper"):
            h = offered(e, special)["packageHash"]
            (archive / bytes(h).hex()).unlink()
            if mode != "forced_publication":
                (mirror / bytes(h).hex()).unlink()
            if mode != "offline_no_keeper":
                assert inspect_offer(self.w3, e, special, archive) == "challenge"
                self.send(e.functions.challenge(special), self.keeper, "bond and challenge")
                if mode == "forced_publication":
                    saved = archived(mirror, h)
                    assert saved is not None
                    self.send(e.functions.publish(lanes[0], 0, saved), self.providers[0], "force publish")
                    (mirror / bytes(h).hex()).unlink()
                else:
                    self.advance(3600)
                    self.send(e.functions.finalize(lanes[0], [0]), self.relay, "refund unanswered and bond")
        self.advance(3 * 86400 if mode == "provider_stall" else 86400)
        if mode == "offline_no_keeper":
            assert inspect_offer(self.w3, e, special, archive) == "unavailable"
            self.send(e.functions.challenge(special), self.keeper, "late challenge rejected", ok=False)
        for lane in lanes:
            indices = [i for i in range(per_provider)
                       if e.functions.jobs(e.functions.slotId(lane, i).call()).call()[0] != 3]
            self.send(e.functions.finalize(lane, indices), self.relay, "finalize remaining slots")
        refunds = e.functions.credit(self.buyer).call()
        paid = sum(e.functions.credit(p).call() for p in self.providers)
        bond = e.functions.CHALLENGE_BOND().call()
        if mode == "forced_publication":
            paid -= bond
        assert refunds + paid == cfg["reserve_per_job"] * cfg["jobs"]
        assert paid == cfg["actual_per_job"] * (cfg["jobs"] - int(mode in ("unanswered", "provider_stall")))
        for party in [*self.providers, self.buyer, self.keeper]:
            if e.functions.credit(party).call():
                self.send(e.functions.withdraw(), party, "withdraw payout/refund/bond")
        assert self.token.functions.balanceOf(e.address).call() == 0
        assert self.token.functions.balanceOf(self.buyer).call() == refunds
        retrieved = 0
        for slot in slots:
            if slot == special and mode == "provider_stall":
                continue
            result = retrieve(self.w3, e, slot, self.reader, archive)
            if result is not None:
                assert result == expected[slot]
                retrieved += 1
                try:
                    retrieve(self.w3, e, slot, PrivateKey.generate(), archive)
                except CryptoError:
                    pass
                else:
                    raise AssertionError("observer recovered plaintext")
        assert retrieved == cfg["jobs"] - int(mode in ("provider_stall","unanswered","offline_no_keeper"))
        by_phase = Counter()
        for row in self.rows:
            by_phase[row["action"]] += row["gas"]
        return {"mode": mode, "jobs": cfg["jobs"], "providers": len(self.providers), "total_paid": paid,
                "returned": refunds, "retrieved_jobs": retrieved, "total_gas": sum(by_phase.values()),
                "transactions": len(self.rows), "calldata_bytes": sum(r["calldata"] for r in self.rows),
                "transaction_fees_wei": sum(r["fee_wei"] for r in self.rows),
                "challenge_bond_micro_usdc": bond if mode in ("unanswered","forced_publication") else 0,
                "gas_by_phase": dict(by_phase), "receipts": self.rows, "allowance_and_setup_excluded": self.setup}


def main():
    case = json.loads((ROOT / "integration/workload.json").read_text())
    modes = ("normal", "forced_publication", "unanswered", "provider_stall", "offline_no_keeper")
    outcomes = []
    for mode in modes:
        with local_chain() as w3, TemporaryDirectory() as td:
            outcomes.append(Run(w3,case).scenario(mode, Path(td)))
    normal, *alternate = outcomes
    normal.update(mechanism="prefunded provider lanes, metered offers, bonded DA challenge and forced encrypted calldata",
                  evm="Cancun, solc 0.8.28 via IR, optimizer 200", watch_seconds=86400, answer_seconds=3600,
                  caveats=["Requires an honest, timely watcher and a retaining archive for offline buyers.",
                           "A late watcher cannot reverse a paid offer after archive loss.",
                           "A challenged publish requires an available copy within one hour.",
                           "Meter and encryption run under a trusted fixture signing key.",
                           "Local archive directories simulate storage; node and archive operation are unpriced."],
                  excluded="deployments, mock mints, native fee funding, reusable ERC-20 allowances, RPC time travel",
                  alternate_paths=alternate)
    print(json.dumps(normal, indent=2))


if __name__ == "__main__":
    main()
