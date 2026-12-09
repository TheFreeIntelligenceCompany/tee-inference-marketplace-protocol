"""Loopback Cancun measurement and separately executed failure scenarios."""
from collections import defaultdict
from hashlib import shake_256
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

from coincurve import PrivateKey as SigningKey
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as ReaderKey, SealedBox

from client import Observer, Journal, Provider, ROOT, Voucher, Wallet, address, request_id, sign
from exchange import context
from local_evm import local_chain

HERE = Path(__file__).resolve().parent
OUT = ROOT / ".cache" / "channel" / "out"


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def denied(action, expected):
    try:
        action()
    except ValueError as error:
        check(expected in str(error), f"unexpected rejection: {error}")
    else:
        raise AssertionError("unexpected acceptance: " + expected)


class Trial:
    def __init__(self, w3, root, workload):
        self.w3, self.root, self.case = w3, root, workload
        self.token = self.deploy("MockUSDC")
        self.contract = self.deploy("BilateralChannel", self.token.address)
        self.observer = Observer(w3, self.contract, confirmations=1)
        self.signer, self.reader = SigningKey(), ReaderKey.generate()
        self.buyer = address(self.signer.public_key)
        self.providers = w3.eth.accounts[:workload["providers"]]
        self.provider_meters = [SigningKey() for _ in self.providers]
        self.relay = w3.eth.accounts[4]
        self.gas, self.bytes, self.transactions = defaultdict(int), defaultdict(int), defaultdict(int)
        self.funded = workload["jobs"] * workload["reserve_per_job"]
        native = w3.eth.send_transaction({"from": self.relay, "to": self.buyer, "value": 10**18})
        check(w3.eth.wait_for_transaction_receipt(native).status == 1, "fixture native funding failed")
        self.send(self.token.functions.mint(self.buyer, self.funded), self.relay)
        self.send(self.token.functions.approve(self.contract.address, self.funded), self.buyer)

    def deploy(self, name, *args):
        artifact = json.loads((OUT / (name + ".sol") / (name + ".json")).read_text())
        factory = self.w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
        submitted = factory.constructor(*args).transact({"from": self.w3.eth.accounts[0]})
        receipt = self.w3.eth.wait_for_transaction_receipt(submitted)
        check(receipt.status == 1, name + " deployment failed")
        return self.w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])

    def receipt(self, tx, success, phase):
        receipt = self.w3.eth.wait_for_transaction_receipt(tx)
        check(receipt.status == int(success), f"unexpected transaction status for {phase or 'setup/failure'}")
        if phase:
            self.gas[phase] += receipt.gasUsed
            self.bytes[phase] += len(bytes(self.w3.eth.get_transaction(tx).input))
            self.transactions[phase] += 1
        return receipt

    def send(self, function, sender, phase=None, success=True):
        args = {"from": sender, "gas": 6_000_000}
        if sender == self.buyer:
            args["nonce"] = self.w3.eth.get_transaction_count(sender)
            payload = function.build_transaction(args)
            signed = self.w3.eth.account.sign_transaction(payload, self.signer.secret)
            tx = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        else:
            tx = function.transact(args)
        return self.receipt(tx, success, phase)

    def outbox_data(self, channel_job):
        index, voucher = channel_job
        with Journal(self.root / f"provider-{index}.db") as journal:
            return journal.outbox(self.observer.separator, self.buyer, voucher.channel, voucher.job)

    def relay_outbox(self, channel_job, *, phase=None, success=True):
        calldata = self.outbox_data(channel_job)
        tx = self.w3.eth.send_transaction({"from": self.relay, "to": self.contract.address,
                                          "data": calldata, "gas": 6_000_000})
        return self.receipt(tx, success, phase)

    def rpc(self, method, params=()):
        answer = self.w3.provider.make_request(method, list(params))
        check("result" in answer, f"Anvil request failed: {method}")
        return answer["result"]

    def open(self, index, deadline, phase=None):
        provider = self.providers[index]
        meter = address(self.provider_meters[index].public_key)
        terms = (provider, meter, bytes(self.reader.public_key), deadline, self.case["rates"])
        deposit = self.funded // len(self.providers)
        salt = secrets.token_bytes(32)
        channel = self.contract.functions.channelFor(self.buyer, salt, terms, deposit).call()
        self.send(self.contract.functions.open(salt, terms, deposit), self.buyer, phase)
        return channel

    def new_voucher(self, channel, deadline, ceiling=None):
        job = request_id(secrets.token_bytes(32), b"channel-meter-fixture", b"synthetic prompt")
        cap = self.case["ceiling_per_job"] if ceiling is None else ceiling
        return Voucher(channel, job, cap, deadline)

    def issue(self, voucher):
        terms = self.observer.snapshot(voucher.channel, voucher.job)[0]
        with Journal(self.root / "wallet.db") as journal:
            wallet = Wallet(self.observer, journal, self.signer, self.reader)
            authorization = wallet.issue(voucher, terms)
        expected = self.contract.functions.voucherDigest(voucher.channel, voucher.job,
                                                        voucher.ceiling, voucher.valid_until).call()
        check(voucher.digest(self.observer.separator) == expected, "authorization type disagreement")
        return authorization

    def provider(self, index, journal):
        return Provider(self.observer, journal, self.providers[index], self.provider_meters[index], self.case["rates"])

    def admit(self, index, voucher, authorization, response=None):
        with Journal(self.root / f"provider-{index}.db") as journal:
            provider = self.provider(index, journal)
            enrollment = provider.admit(voucher, authorization)
            if response is not None:
                provider.prepare(voucher, authorization, enrollment, response, tuple(self.case["counters"]))

    def reconcile(self, index, voucher, status):
        for path in ["wallet.db", f"provider-{index}.db"]:
            with Journal(self.root / path) as journal:
                check(journal.reconcile(self.observer, self.buyer, voucher) == status, "unexpected reconciliation")


def workload(trial):
    t, case = trial, trial.case
    deadline = t.w3.eth.get_block("latest").timestamp + 900
    channels = [t.open(i, deadline, "fund") for i in range(len(t.providers))]
    t.rpc("evm_mine")  # Anvil depth marker, no transaction.
    start_height = t.w3.eth.block_number
    completed = []
    for i in range(case["jobs"]):
        index = i % len(channels)
        voucher = t.new_voucher(channels[index], deadline)
        authorization = t.issue(voucher)
        plain = shake_256(voucher.job).digest(case["response_bytes_per_job"])
        t.admit(index, voucher, authorization, plain)
        completed.append((index, voucher, plain))
    check(t.w3.eth.block_number == start_height, "job authorization or metering generated an on-chain write")
    # The wallet and provider journals were closed before any response was relayed.
    for index, voucher, _ in completed:
        t.relay_outbox((index, voucher), phase="claim")
    t.rpc("evm_mine")
    for index, voucher, _ in completed:
        t.reconcile(index, voucher, "settled")
    expected_paid = case["jobs"] * case["actual_per_job"]
    expected_return = t.funded - expected_paid
    per_provider = expected_paid // len(t.providers)
    check(all(t.contract.functions.state(channel).call()[3] == per_provider for channel in channels),
          "incorrect per-channel spend")

    t.rpc("evm_setNextBlockTimestamp", [deadline])
    for channel in channels:
        t.send(t.contract.functions.close(channel), t.relay, "close")
    check(t.contract.functions.credit(t.buyer).call() == expected_return, "wrong refund credit")
    for account in [*t.providers, t.buyer]:
        t.send(t.contract.functions.withdraw(), account, "withdraw")
    t.rpc("evm_mine")
    check(all(t.token.functions.balanceOf(provider).call() == per_provider for provider in t.providers), "provider credit")
    check(t.token.functions.balanceOf(t.buyer).call() == expected_return, "buyer refund")
    check(t.token.functions.balanceOf(t.contract.address).call() == 0, "nonzero residual escrow")

    # A new observer has neither provider connections nor the payment journal.
    recovered = Observer(t.w3, t.contract, confirmations=1)
    for _, voucher, original in completed:
        reply, amount, tx = recovered.recover(voucher.channel, voucher.job, t.reader)
        check(reply == original and amount == case["actual_per_job"], "plaintext mismatch or wrong payment")
        check(original not in bytes(tx.input), "plaintext unexpectedly published")
    return dict(
        mechanism="two reusable bilateral channels with off-chain capped job vouchers and full ciphertext in each claim",
        jobs=len(completed), retrieved_jobs=len(completed), funded=t.funded,
        total_paid=expected_paid, returned=expected_return, total_gas=sum(t.gas.values()),
        transactions=sum(t.transactions.values()), calldata_bytes=sum(t.bytes.values()),
        gas_by_phase=dict(t.gas), transactions_by_phase=dict(t.transactions), calldata_by_phase=dict(t.bytes),
        buyer_vouchers_issued=len(completed), funded_channels=len(channels),
        offchain_job_preparation_block_delta=0, evm=case["evm"], solc=case["solc"], client=t.w3.client_version,
        excluded="deploy, mint, native fee funding and one shared ERC-20 allowance; negative trials use a separate chain",
        caveats=[
            "One on-chain claim carrying the full envelope per paid job. Funding is reused and claims are asynchronous.",
            "Admission requires a canonical chain view and all workers per actor to share the same SQLite journal.",
            "One-block confirmation depth and locally advanced expiry are experiment settings; production finality and archive access are external dependencies.",
            "Fixture meter recorded synthetic counts and sealed buyer ciphertext. Hardware execution and correct encryption by a hostile authorized meter remain unproven.",
            "Recovery requires direct claim transactions, canonical inclusion before deadline, archive access and buyer key retention. The contract accepts forwarded claims, which the base observer cannot decode.",
            "Release material exposed by a reverted or orphaned transaction can still be read by its intended buyer.",
        ],
    )


def failures(trial):
    t = trial
    deadline = t.w3.eth.get_block("latest").timestamp + 900
    a = t.open(0, deadline)
    ready = t.new_voucher(a, deadline, 4_800)
    denied(lambda: t.issue(ready), "missing confirmed funding")
    b = t.open(1, deadline)
    t.rpc("evm_mine")
    auth = t.issue(ready)
    plain = b"durable result recovered after both sessions exit"
    t.admit(0, ready, auth, plain)
    denied(lambda: t.issue(ready), "capacity")
    denied(lambda: t.admit(0, ready, auth), "capacity")
    overflow = t.new_voucher(a, deadline, 1_201)
    denied(lambda: t.issue(overflow), "simultaneous voucher ceilings")
    bypass_wallet = sign(t.signer, overflow.digest(t.observer.separator))
    denied(lambda: t.admit(0, overflow, bypass_wallet), "simultaneous voucher ceilings")
    abandoned = t.new_voucher(b, deadline)
    abandoned_auth = t.issue(abandoned)
    t.admit(1, abandoned, abandoned_auth)
    denied(lambda: t.relay_outbox((1, abandoned)), "no durable envelope")
    denied(lambda: t.issue(abandoned), "duplicate job authorization")
    denied(lambda: t.admit(1, abandoned, abandoned_auth), "duplicate job authorization")

    snapshot = t.rpc("evm_snapshot")
    first = t.relay_outbox((0, ready))
    t.rpc("evm_mine")
    check(t.observer.recover(a, ready.job, t.reader)[0] == plain, "buyer could not recover paid ciphertext")
    check(t.rpc("evm_revert", [snapshot]), "snapshot restore failed")
    denied(lambda: t.observer.recover(a, ready.job, t.reader), "confirmed delivery not found")
    t.rpc("evm_increaseTime", [5])
    t.rpc("evm_mine")
    replacement = t.relay_outbox((0, ready))
    t.rpc("evm_mine")
    check(first.blockHash != replacement.blockHash, "expected replacement block")
    restored, _, restored_tx = t.observer.recover(a, ready.job, t.reader)
    check(restored == plain, "replacement not retrievable")
    denied(lambda: t.observer.recover(a, ready.job, ReaderKey.generate()), "recipient mismatch")
    _, envelope = t.contract.decode_function_input(restored_tx.input)
    packet = envelope["encrypted"]
    aad = context(a, ready.job, t.reader.public_key)
    inner = crypto_aead_xchacha20poly1305_ietf_decrypt(packet[24:], aad, packet[:24], envelope["release"])
    try:
        SealedBox(ReaderKey.generate()).decrypt(inner)
    except CryptoError:
        pass
    else:
        raise AssertionError("public release exposed the buyer-encrypted envelope")
    replay = t.relay_outbox((0, ready), success=False)
    check(t.contract.functions.state(a).call()[3] == t.case["actual_per_job"], "replay increased debit")

    t.reconcile(0, ready, "settled")
    colliding = Voucher(b, ready.job, t.case["ceiling_per_job"], deadline)
    denied(lambda: t.issue(colliding), "duplicate job authorization")
    second_provider = sign(t.signer, colliding.digest(t.observer.separator))
    t.admit(1, colliding, second_provider, b"independently authorized second provider")
    with Journal(t.root / "provider-1.db") as journal:
        check(journal.reconcile(t.observer, t.buyer, colliding) == "pending",
              "first channel claim satisfied the second channel's journal")
    t.relay_outbox((1, colliding))
    t.rpc("evm_mine")
    with Journal(t.root / "provider-1.db") as journal:
        check(journal.reconcile(t.observer, t.buyer, colliding) == "settled", "second channel still pending")
    check(t.observer.recover(b, colliding.job, t.reader)[0] == b"independently authorized second provider",
          "second channel used the first channel's envelope")

    forwarded = t.new_voucher(a, deadline)
    t.admit(0, forwarded, t.issue(forwarded), b"forwarded fixture envelope")
    forwarder = t.deploy("ClaimForwarder")
    t.send(forwarder.functions.forward(t.contract.address, t.outbox_data((0, forwarded))), t.relay)
    t.rpc("evm_mine")
    check(t.contract.functions.paidJob(a, forwarded.job).call(), "forwarded claim did not settle")
    denied(lambda: t.observer.recover(a, forwarded.job, t.reader), "missing canonical claim receipt")

    t.rpc("evm_setNextBlockTimestamp", [deadline])
    t.send(t.contract.functions.close(b), t.relay)
    t.send(t.contract.functions.withdraw(), t.buyer)
    t.rpc("evm_mine")
    t.reconcile(1, abandoned, "expired")
    abandoned_refund = t.funded // len(t.providers) - t.case["actual_per_job"]
    check(t.token.functions.balanceOf(t.buyer).call() == abandoned_refund, "abandoned channel refund")
    return dict(unconfirmed_funding_rejected=True, wallet_and_provider_overreservation_denied=True,
        restart_duplicate_admission_denied=True, buyer_and_provider_absent_at_relay=True,
        orphaned_delivery_rejected_then_reincluded=True, claim_replay_status=replay.status,
        claim_replay_gas=replay.gasUsed, provider_disappearance_refund=abandoned_refund,
        wrong_reader_rejected=True, base_observer_rejects_accepted_forwarded_claim=True,
        honest_wallet_rejects_cross_channel_duplicate=True, separate_channel_signatures_pay_both_providers=True)


def main():
    case = json.loads((ROOT / "integration" / "workload.json").read_text())
    check(case["jobs"] % case["providers"] == 0 and case["checkpoints_per_job"] == 1
          and case["solc"] == "0.8.28" and case["evm"] == "cancun", "unsupported benchmark manifest")
    with TemporaryDirectory(prefix="channel-measure-") as td, local_chain() as w3:
        result = workload(Trial(w3, Path(td), case))
    with TemporaryDirectory(prefix="channel-failures-") as td, local_chain() as w3:
        result["failure_trials"] = failures(Trial(w3, Path(td), case))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
