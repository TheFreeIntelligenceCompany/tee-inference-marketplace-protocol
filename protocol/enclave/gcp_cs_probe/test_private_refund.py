"""Synthetic tests for the buyer-owned Base Sepolia trial refund path."""
from types import SimpleNamespace

import pytest
from nacl.public import PrivateKey as ReaderKey, SealedBox

import private_refund
from qwen_chain import DELIVERY_CHANNEL_ADDRESS, TEST_USDC_ADDRESS
from private_transport import encode


BUYER = "0x1111111111111111111111111111111111111111"
SELLER = "0x2E58DB06a32EAF5Bb9969cF118d6E88Aefdf5AC1"
METER = "0x2222222222222222222222222222222222222222"
READER = b"r" * 32
CHANNEL = b"c" * 32
JOB = b"j" * 32
DEPOSIT = 10_000


class Fn:
    def __init__(self, fn):
        self.fn = fn

    def call(self):
        return self.fn()


class Events:
    def __init__(self, chain):
        self.chain = chain

    def Closed(self):
        return SimpleNamespace(get_logs=lambda **kw: list(self.chain.closed_logs))

    def Withdrawn(self):
        return SimpleNamespace(get_logs=lambda **kw: list(self.chain.withdrawn_logs))

    def Delivered(self):
        return SimpleNamespace(get_logs=lambda **kw: list(self.chain.delivered_logs))


class Chain:
    def __init__(self, *, spent=0, paid=False, closed=False, credit=0, buyer=BUYER,
                 chain_id=84532):
        self.buyer = buyer
        self.provider = SELLER
        self.contract_address = DELIVERY_CHANNEL_ADDRESS
        self.token_address = TEST_USDC_ADDRESS
        self.separator = b"d" * 32
        self.w3 = SimpleNamespace(eth=SimpleNamespace(
            chain_id=chain_id,
            block_number=100,
            get_block=lambda block: {"timestamp": 10_000, "hash": b"h" * 32},
            get_transaction=lambda tx: {"from": BUYER, "to": self.contract_address,
                                        "blockNumber": 100},
            get_transaction_receipt=lambda tx: {"status": 1, "blockNumber": 100,
                                                 "blockHash": b"h" * 32},
        ))
        self.spent, self.paid, self.closed, self.credit = spent, paid, closed, credit
        self.balance = 50_000
        self.calls = []
        self.closed_logs, self.withdrawn_logs, self.delivered_logs = [], [], []
        self.terms = ((SELLER, METER, READER, 9_999, (1_000_000, 0, 2_000_000, 0), 0),
                      BUYER, DEPOSIT, spent, closed)
        self.events = Events(self)

        class Functions:
            def __getattr__(inner, name):
                if name == "state":
                    return lambda channel: Fn(lambda: self.terms)
                if name == "paidJob":
                    return lambda channel, job: Fn(lambda: self.paid)
                if name == "credit":
                    return lambda account: Fn(lambda: self.credit)
                if name == "close":
                    return lambda channel: Fn(lambda: ("close", channel))
                if name == "withdraw":
                    return lambda: Fn(lambda: ("withdraw",))
                raise AssertionError(name)

        self.contract = SimpleNamespace(functions=Functions(), events=self.events)
        self.contract.functions.token = lambda: Fn(lambda: self.token_address)
        self.token = SimpleNamespace(functions=SimpleNamespace(
            balanceOf=lambda account: Fn(lambda: self.balance)))

    def _send(self, fn):
        operation = fn.call()
        self.calls.append(operation)
        if operation[0] == "close":
            self.closed = True
            self.terms = (*self.terms[:-1], True)
            refund = DEPOSIT - self.spent
            self.credit += refund
            self.closed_logs.append({"args": {"channel": CHANNEL, "returned": refund},
                                     "transactionHash": "0xclose", "blockNumber": 100})
            return "0xclose", {"status": 1, "blockNumber": 100}
        if operation[0] == "withdraw":
            amount = self.credit
            self.credit = 0
            self.balance += amount
            self.withdrawn_logs.append({"args": {"account": BUYER, "amount": amount},
                                        "transactionHash": "0xwithdraw", "blockNumber": 100})
            return "0xwithdraw", {"status": 1, "blockNumber": 100}
        raise AssertionError(operation)


def approval(*, case="cancel", buyer=BUYER, spent=0):
    # Wire values are patched below so these tests do not construct signatures.
    return {"start_block": 90, "payload": {"buyer": buyer, "deposit": DEPOSIT,
                         "salt": "02" * 32,
                         "channel_salt": "01" * 32,
                         "terms": {"provider": SELLER, "meter": METER,
                                   "reader": READER.hex(), "deadline": 9_999,
                                   "rates": [1_000_000, 0, 2_000_000, 0], "auth_mode": 0},
                         "voucher": {"channel": CHANNEL.hex(), "job": JOB.hex(),
                                     "ceiling": DEPOSIT, "valid_until": 9_900},
                         "voucher_sig": "00" * 65,
                         "settings": {},
                         "chat": {"messages": [{"role": "user", "content": "synthetic"}]}}}


@pytest.fixture
def setup(monkeypatch, tmp_path):
    root = tmp_path / "case"
    root.mkdir(mode=0o700)
    monkeypatch.setattr(private_refund, "_restore_approval", lambda root, reader: approval())
    monkeypatch.setattr(private_refund, "channel_id", lambda *args: CHANNEL)
    monkeypatch.setattr(private_refund, "verify_voucher", lambda *args: True)
    return Chain(), root, SimpleNamespace(public_key=READER)


def test_cancelled_expired_trial_closes_and_returns_full_deposit(setup):
    chain, root, reader = setup
    result = private_refund.refund_trial(chain, "runtime", 128, reader, root, "cancel")
    assert result["amount"] == DEPOSIT
    assert result["close_tx"] == "0xclose"
    assert result["withdraw_tx"] == "0xwithdraw"
    assert chain.credit == 0
    assert chain.balance == 50_000 + DEPOSIT
    assert len(chain.calls) == 2


def test_rejects_wrong_chain_before_sending(setup):
    _, root, reader = setup
    chain = Chain(chain_id=1)
    with pytest.raises(ValueError):
        private_refund.refund_trial(chain, "runtime", 128, reader, root, "cancel")
    assert not chain.calls


def test_rejects_unexpected_buyer_before_sending(setup, monkeypatch):
    _, root, reader = setup
    chain = Chain()
    monkeypatch.setattr(private_refund, "_restore_approval", lambda root, reader: approval(buyer="0x5555555555555555555555555555555555555555"))
    with pytest.raises(ValueError):
        private_refund.refund_trial(chain, "runtime", 128, reader, root, "cancel")
    assert not chain.calls


def test_unpaid_expired_trial_refunds_full_deposit_even_without_delivery(setup):
    chain, root, reader = setup
    result = private_refund.refund_trial(chain, "runtime", 128, reader, root, "one")
    assert result["amount"] == DEPOSIT
    assert len(chain.calls) == 2


def test_rejects_unknown_spend_without_sending(setup):
    _, root, reader = setup
    chain = Chain(spent=1)
    with pytest.raises(ValueError):
        private_refund.refund_trial(chain, "runtime", 128, reader, root, "cancel")
    assert not chain.calls


def test_refuses_unrelated_existing_buyer_credit(setup):
    _, root, reader = setup
    chain = Chain(credit=1)
    with pytest.raises(ValueError):
        private_refund.refund_trial(chain, "runtime", 128, reader, root, "cancel")
    assert not chain.calls


def test_already_withdrawn_refund_is_idempotently_recovered(setup):
    chain, root, reader = setup
    chain.closed = True
    chain.terms = (*chain.terms[:-1], True)
    chain.closed_logs = [{"args": {"channel": CHANNEL, "returned": DEPOSIT},
                          "transactionHash": "0xclose", "blockNumber": 100}]
    chain.withdrawn_logs = [{"args": {"account": BUYER, "amount": DEPOSIT},
                             "transactionHash": "0xwithdraw", "blockNumber": 100}]
    chain.balance += DEPOSIT
    private_refund._write_state(
        root / private_refund.STATE_FILE,
        {"version": 1, "channel": CHANNEL.hex(), "job": JOB.hex(),
         "buyer": chain.buyer, "amount": DEPOSIT, "start_block": 90,
         "stage": "withdraw_intent", "balance_before": 50_000,
         "intent_block": 100})
    result = private_refund.refund_trial(chain, "runtime", 128, reader, root, "cancel")
    assert result["withdraw_tx"] == "0xwithdraw"
    assert not chain.calls


def test_restart_after_close_finishes_the_existing_refund_credit(setup):
    chain, root, reader = setup
    chain.closed = True
    chain.terms = (*chain.terms[:-1], True)
    chain.credit = DEPOSIT
    chain.closed_logs = [{"args": {"channel": CHANNEL, "returned": DEPOSIT},
                          "transactionHash": "0xclose", "blockNumber": 100}]
    result = private_refund.refund_trial(chain, "runtime", 128, reader, root, "cancel")
    assert result["amount"] == DEPOSIT
    assert result["close_tx"] == "0xclose"
    assert result["withdraw_tx"] == "0xwithdraw"
    assert [call[0] for call in chain.calls] == ["withdraw"]


def test_paid_trial_refunds_only_amount_left_after_verified_recovery(setup, monkeypatch):
    chain, root, reader = setup
    chain.paid = True
    chain.spent = 125
    chain.terms = (chain.terms[0], chain.terms[1], chain.terms[2], 125, chain.terms[4])
    chain.amount = 125
    chain.delivered_logs = [{"args": {"channel": CHANNEL, "job": JOB},
                             "transactionHash": "0xclaim", "blockNumber": 100}]
    envelope = SimpleNamespace(channel=CHANNEL,
                               receipt=SimpleNamespace(job=JOB))
    monkeypatch.setattr(private_refund, "recover_private_claim",
                        lambda *args, **kwargs: ({}, envelope, {"amount": 125}))
    result = private_refund.refund_trial(chain, "runtime", 128, reader, root, "one")
    assert result["amount"] == DEPOSIT - 125
    assert chain.balance == 50_000 + DEPOSIT - 125


def test_paid_trial_rejects_recovered_job_mismatch_before_sending(setup, monkeypatch):
    chain, root, reader = setup
    chain.paid = True
    chain.spent = 125
    chain.terms = (chain.terms[0], chain.terms[1], chain.terms[2], 125, chain.terms[4])
    chain.amount = 125
    chain.delivered_logs = [{"args": {"channel": CHANNEL, "job": JOB},
                             "transactionHash": "0xclaim", "blockNumber": 100}]
    envelope = SimpleNamespace(channel=CHANNEL,
                               receipt=SimpleNamespace(job=b"x" * 32))
    monkeypatch.setattr(private_refund, "recover_private_claim",
                        lambda *args, **kwargs: ({}, envelope, {"amount": 125}))
    with pytest.raises(ValueError):
        private_refund.refund_trial(chain, "runtime", 128, reader, root, "one")
    assert not chain.calls


def test_restore_requires_private_owned_sealed_approval(tmp_path):
    root = tmp_path / "sealed"
    root.mkdir(mode=0o700)
    key = ReaderKey.generate()
    auth = approval()
    (root / "approval.sealed").write_bytes(SealedBox(key.public_key).encrypt(encode(auth)))
    (root / "approval.sealed").chmod(0o600)
    assert private_refund._restore_approval(root, key) == auth
    (root / "approval.sealed").chmod(0o644)
    with pytest.raises(ValueError):
        private_refund._restore_approval(root, key)
