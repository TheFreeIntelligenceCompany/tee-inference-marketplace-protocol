"""Synthetic tests for the buyer-owned Base Sepolia trial refund path."""
from types import SimpleNamespace

import pytest
from eth_utils import keccak
from nacl.public import PrivateKey as ReaderKey, SealedBox

import private_refund
from private_client import SettledButUnverified
from qwen_chain import DELIVERY_CHANNEL_ADDRESS, TEST_USDC_ADDRESS
from private_transport import encode


BUYER = "0x1111111111111111111111111111111111111111"
SELLER = "0x2E58DB06a32EAF5Bb9969cF118d6E88Aefdf5AC1"
METER = "0x2222222222222222222222222222222222222222"
READER = b"r" * 32
CHANNEL = b"c" * 32
JOB = b"j" * 32
CLAIM_TX = "0x" + (b"t" * 32).hex()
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
        return SimpleNamespace(get_logs=lambda **kw: self._page(self.chain.closed_logs, **kw))

    def Withdrawn(self):
        return SimpleNamespace(get_logs=lambda **kw: self._page(self.chain.withdrawn_logs, **kw))

    def Delivered(self):
        return SimpleNamespace(get_logs=lambda **kw: self._page(self.chain.delivered_logs, **kw),
                               process_receipt=lambda receipt, **kw: [SimpleNamespace(
                                   address=self.chain.contract_address, transactionHash=b"t" * 32,
                                   blockHash=b"h" * 32, blockNumber=receipt["blockNumber"], logIndex=0,
                                   args=SimpleNamespace(channel=CHANNEL, job=JOB,
                                                        packageHash=keccak(b"x"), amount=125))])

    def RecoveryData(self):
        return SimpleNamespace(process_receipt=lambda receipt, **kw: [SimpleNamespace(
            address=self.chain.contract_address, transactionHash=b"t" * 32,
            blockHash=b"h" * 32, blockNumber=receipt["blockNumber"], logIndex=1,
            args=SimpleNamespace(channel=CHANNEL, job=JOB, encrypted=b"x", release=b"r"))])

    def Skipped(self):
        return SimpleNamespace(process_receipt=lambda receipt, **kw: self.chain.batch_skips)

    def _page(self, logs, **kwargs):
        start = kwargs["from_block"]
        end = self.chain.w3.eth.block_number if kwargs["to_block"] == "latest" else kwargs["to_block"]
        return [log for log in logs if start <= log["blockNumber"] <= end]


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
            get_transaction=lambda tx: {"from": private_refund.KEEPER if self.claim_tx and tx == CLAIM_TX else BUYER,
                                        "to": self.contract_address, "blockNumber": 100,
                                        "input": b"claim", "hash": b"t" * 32, "blockHash": b"h" * 32},
            get_transaction_receipt=lambda tx: {"status": 1, "blockNumber": 100,
                                                 "blockHash": b"h" * 32, "transactionHash": b"t" * 32},
        ))
        self.spent, self.paid, self.closed, self.credit = spent, paid, closed, credit
        self.balance = 50_000
        self.claim_tx = False
        self.batch_skips = []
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

        self.contract = SimpleNamespace(functions=Functions(), events=self.events,
                                        address=self.contract_address)
        self.contract.decode_function_input = lambda tx_input: (
            SimpleNamespace(fn_name="claim"),
            {"channel": CHANNEL, "receipt": {"job": JOB, "counters": (125, 0, 0, 0),
                                                "packageHash": keccak(b"x"), "releaseHash": keccak(b"r")},
             "encrypted": b"x", "release": b"r", "ceiling": DEPOSIT,
             "validUntil": 9_900, "voucher": b"\x00" * 65, "witness": b"\x00" * 65})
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
    monkeypatch.setattr(private_refund, "verify_receipt", lambda *args: True)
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


def test_paired_refund_rejects_approval_bound_to_single_batch_before_transactions(setup, monkeypatch):
    from private_engine import profile
    chain, root, reader = setup
    auth = approval()
    auth["proof"] = {"identity": {"settings": {"profile": profile(32, batch_size=1)}}}
    auth["payload"]["settings"] = {"profile": profile(32, batch_size=1)}
    monkeypatch.setattr(private_refund, "_restore_approval", lambda *_a: auth)
    with pytest.raises(ValueError, match="unapproved execution profile"):
        private_refund.refund_trial(chain, "runtime", 32, reader, root, "paired", batch_size=2)
    assert not chain.calls


@pytest.mark.parametrize("legacy", [False, True])
def test_paired_refund_validates_exact_supported_profile_variants(setup, monkeypatch, legacy):
    from copy import deepcopy
    import private_trial
    from private_engine import profile

    chain, _, reader = setup
    auth = approval()
    approved = profile(32, batch_size=2)
    if legacy:
        approved = deepcopy(approved)
        approved.pop("delivery")
    chat = {"messages": [{"role": "user", "content": "synthetic"}], "tools": []}
    auth["proof"] = {"identity": {"settings": {"profile": approved}}}
    auth["payload"]["settings"] = {"profile": deepcopy(approved)}
    auth["payload"]["chat"] = chat
    monkeypatch.setattr(private_trial, "synthetic", lambda _case: chat)

    payload, _, voucher, channel, job, start_block = private_refund._validate(
        chain, auth, reader, "paired", batch_size=2)
    assert payload is auth["payload"]
    assert voucher.job == job == JOB
    assert channel == CHANNEL and start_block == 90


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
    chain.delivered_logs = [{"args": {"channel": CHANNEL, "job": JOB, "amount": 125},
                             "transactionHash": CLAIM_TX, "blockNumber": 100}]
    envelope = SimpleNamespace(channel=CHANNEL,
                               receipt=SimpleNamespace(job=JOB))
    monkeypatch.setattr(private_refund, "recover_private_claim",
                        lambda *args, **kwargs: ({}, envelope,
                                                 {"amount": 125, "tx": CLAIM_TX, "block": 100}))
    result = private_refund.refund_trial(chain, "runtime", 128, reader, root, "one")
    assert result["amount"] == DEPOSIT - 125
    assert chain.balance == 50_000 + DEPOSIT - 125


def test_paid_trial_rejects_recovered_job_mismatch_before_sending(setup, monkeypatch):
    chain, root, reader = setup
    chain.paid = True
    chain.spent = 125
    chain.terms = (chain.terms[0], chain.terms[1], chain.terms[2], 125, chain.terms[4])
    chain.amount = 125
    chain.delivered_logs = [{"args": {"channel": CHANNEL, "job": JOB, "amount": 125},
                             "transactionHash": CLAIM_TX, "blockNumber": 100}]
    envelope = SimpleNamespace(channel=CHANNEL,
                               receipt=SimpleNamespace(job=b"x" * 32))
    monkeypatch.setattr(private_refund, "recover_private_claim",
                        lambda *args, **kwargs: ({}, envelope,
                                                 {"amount": 125, "tx": CLAIM_TX, "block": 100}))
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


def test_settled_but_unverified_claim_refunds_only_canonical_unused_balance(setup, monkeypatch):
    chain, root, reader = setup
    chain.paid = True
    chain.spent = 125
    chain.terms = (chain.terms[0], chain.terms[1], chain.terms[2], 125, chain.terms[4])
    chain.amount = 125
    chain.claim_tx = True
    chain.delivered_logs = [{"args": {"channel": CHANNEL, "job": JOB, "amount": 125},
                             "transactionHash": CLAIM_TX, "blockNumber": 100}]
    settlement = {"tx": CLAIM_TX, "amount": 125, "block": 100,
                  "channel": CHANNEL.hex(), "job": JOB.hex()}

    def unverified(*args, **kwargs):
        raise SettledButUnverified(settlement)

    monkeypatch.setattr(private_refund, "recover_private_claim", unverified)
    result = private_refund.refund_trial(chain, "runtime", 128, reader, root, "one")
    assert result["amount"] == DEPOSIT - 125
    assert result["settlement_verified"] is True
    assert result["private_execution_verified"] is False
    assert result["settlement_tx"] == CLAIM_TX
    assert chain.balance == 50_000 + DEPOSIT - 125


def test_settled_but_unverified_batch_refunds_only_unique_accepted_duplicate(setup, monkeypatch):
    chain, root, reader = setup
    chain.paid = True
    chain.spent = 125
    chain.terms = (chain.terms[0], chain.terms[1], chain.terms[2], 125, chain.terms[4])
    chain.amount = 125
    chain.claim_tx = True
    chain.delivered_logs = [{"args": {"channel": CHANNEL, "job": JOB, "amount": 125},
                             "transactionHash": CLAIM_TX, "blockNumber": 100}]
    settlement = {"tx": CLAIM_TX, "amount": 125, "block": 100,
                  "channel": CHANNEL.hex(), "job": JOB.hex()}
    direct = chain.contract.decode_function_input(b"claim")[1]
    entry = {"channel": CHANNEL, "ceiling": DEPOSIT, "validUntil": 9_900,
             "voucher": b"\x00" * 65, "witness": b"\x00" * 65,
             "encrypted": b"x", "release": b"r", "receipt": direct["receipt"]}
    chain.contract.decode_function_input = lambda _raw: (SimpleNamespace(fn_name="settleMany"),
                                                         {"entries": [entry, dict(entry)]})
    chain.batch_skips = [SimpleNamespace(address=chain.contract_address, transactionHash=b"t" * 32,
                                         blockHash=b"h" * 32, blockNumber=100, logIndex=2,
                                         args=SimpleNamespace(index=1, channel=CHANNEL, job=JOB,
                                                              reason=b"already paid"))]

    def unverified(*args, **kwargs):
        raise SettledButUnverified(settlement)

    monkeypatch.setattr(private_refund, "recover_private_claim", unverified)
    result = private_refund.refund_trial(chain, "runtime", 128, reader, root, "one")
    assert result["amount"] == DEPOSIT - 125
    assert result["settlement_verified"] is True
    assert result["private_execution_verified"] is False


def test_settled_but_unverified_mismatched_spend_fails_closed(setup, monkeypatch):
    chain, root, reader = setup
    chain.paid = True
    chain.spent = 126
    chain.terms = (chain.terms[0], chain.terms[1], chain.terms[2], 126, chain.terms[4])
    chain.amount = 125
    chain.claim_tx = True
    chain.delivered_logs = [{"args": {"channel": CHANNEL, "job": JOB, "amount": 125},
                             "transactionHash": CLAIM_TX, "blockNumber": 100}]

    def unverified(*args, **kwargs):
        raise SettledButUnverified({"tx": CLAIM_TX, "amount": 125, "block": 100,
                                    "channel": CHANNEL.hex(), "job": JOB.hex()})

    monkeypatch.setattr(private_refund, "recover_private_claim", unverified)
    with pytest.raises(ValueError):
        private_refund.refund_trial(chain, "runtime", 128, reader, root, "one")
    assert not chain.calls


@pytest.mark.parametrize(("field", "bad_value"), [
    ("tx", "0xother"),
    ("amount", 124),
    ("block", 99),
    ("channel", "64" * 32),
    ("job", "65" * 32),
])
def test_unverified_settlement_reference_mismatch_fails_closed(setup, monkeypatch, field, bad_value):
    chain, root, reader = setup
    chain.paid = True
    chain.spent = 125
    chain.terms = (chain.terms[0], chain.terms[1], chain.terms[2], 125, chain.terms[4])
    chain.amount = 125
    chain.claim_tx = True
    chain.delivered_logs = [{"args": {"channel": CHANNEL, "job": JOB, "amount": 125},
                             "transactionHash": CLAIM_TX, "blockNumber": 100}]
    settlement = {"tx": CLAIM_TX, "amount": 125, "block": 100,
                  "channel": CHANNEL.hex(), "job": JOB.hex()}
    settlement[field] = bad_value

    def unverified(*args, **kwargs):
        raise SettledButUnverified(settlement)

    monkeypatch.setattr(private_refund, "recover_private_claim", unverified)
    with pytest.raises(ValueError):
        private_refund.refund_trial(chain, "runtime", 128, reader, root, "one")
    assert not chain.calls


def test_unverified_noncanonical_delivery_fails_closed(setup, monkeypatch):
    chain, root, reader = setup
    chain.paid = True
    chain.spent = 125
    chain.terms = (chain.terms[0], chain.terms[1], chain.terms[2], 125, chain.terms[4])
    chain.amount = 125
    chain.claim_tx = True
    chain.delivered_logs = [{"args": {"channel": CHANNEL, "job": JOB, "amount": 125},
                             "transactionHash": CLAIM_TX, "blockNumber": 100}]
    chain.w3.eth.get_block = lambda block: {"timestamp": 10_000, "hash": b"z" * 32}
    monkeypatch.setattr(private_refund, "recover_private_claim",
                        lambda *args, **kwargs: pytest.fail("recovery must follow canonicality check"))
    with pytest.raises(ValueError, match="not canonical"):
        private_refund.refund_trial(chain, "runtime", 128, reader, root, "one")
    assert not chain.calls


def test_delivery_rejects_transaction_block_hash_mismatch_before_recovery(setup, monkeypatch):
    chain, root, reader = setup
    chain.paid = True
    chain.spent = 125
    chain.terms = (chain.terms[0], chain.terms[1], chain.terms[2], 125, chain.terms[4])
    chain.amount = 125
    chain.claim_tx = True
    chain.delivered_logs = [{"args": {"channel": CHANNEL, "job": JOB, "amount": 125},
                             "transactionHash": CLAIM_TX, "blockNumber": 100}]
    chain.w3.eth.get_transaction = lambda _tx: {
        "from": private_refund.KEEPER, "to": chain.contract_address,
        "blockNumber": 100, "blockHash": b"x" * 32, "hash": b"t" * 32, "input": b"claim",
    }
    monkeypatch.setattr(private_refund, "recover_private_claim",
                        lambda *args, **kwargs: pytest.fail("recovery must follow canonicality check"))
    with pytest.raises(ValueError, match="not canonical"):
        private_refund.refund_trial(chain, "runtime", 128, reader, root, "one")
    assert not chain.calls


def test_refund_search_paginates_to_find_old_canonical_close(setup):
    chain, root, reader = setup
    chain.w3.eth.block_number = 5_000
    chain.closed_logs = [{"args": {"channel": CHANNEL, "returned": DEPOSIT},
                          "transactionHash": "0xclose", "blockNumber": 100}]
    assert private_refund._find_channel_close(chain, 90, CHANNEL, DEPOSIT) == ("0xclose", 100)


def test_unresolved_withdrawal_intent_never_submits_again(setup):
    chain, root, reader = setup
    chain.closed = True
    chain.terms = (*chain.terms[:-1], True)
    chain.credit = DEPOSIT
    chain.closed_logs = [{"args": {"channel": CHANNEL, "returned": DEPOSIT},
                          "transactionHash": "0xclose", "blockNumber": 100}]
    private_refund._write_state(
        root / private_refund.STATE_FILE,
        {"version": 1, "channel": CHANNEL.hex(), "job": JOB.hex(),
         "buyer": chain.buyer, "amount": DEPOSIT, "start_block": 90,
         "stage": "withdraw_intent", "balance_before": 50_000,
         "intent_block": 100})
    with pytest.raises(RuntimeError, match="indeterminate"):
        private_refund.refund_trial(chain, "runtime", 128, reader, root, "cancel")
    assert not chain.calls
