"""Regression tests for a seller-only testnet proceeds withdrawal helper."""

from __future__ import annotations

from coincurve import PrivateKey
import pytest

import qwen_payout
from qwen_payout import PayoutError, execute_payout, load_role_keys
from timp.wire import address_from_privkey, domain_separator, withdraw_to_digest


class _Call:
    def __init__(self, value):
        self.value = value

    def call(self, tx=None):
        return self.value


class _Simulation(_Call):
    def __init__(self, value, values):
        super().__init__(value)
        self.values = values

    def call(self, tx=None):
        self.values["simulation_sender"] = tx["from"]
        return self.value


class _Functions:
    def __init__(self, values):
        self.values = values
        self.signature_call = None

    def credit(self, account):
        return _Call(self.values["credit"])

    def withdrawNonces(self, account):
        return _Call(self.values["nonce"])

    def withdrawToDigest(self, account, recipient, nonce, deadline):
        digest = self.values["digest"](account, recipient, nonce, deadline)
        return _Call(digest)

    def withdrawToWithSig(self, account, recipient, nonce, deadline, signature):
        self.signature_call = (account, recipient, nonce, deadline, signature)
        return _Simulation(self.values["simulation_amount"], self.values)


class _TokenFunctions:
    def __init__(self, values):
        self.values = values

    def balanceOf(self, account):
        return _Call(self.values["balance"])


class _Event:
    def __init__(self, values):
        self.values = values

    def process_receipt(self, receipt, errors=None):
        return [{"address": self.values["contract_address"],
                 "args": {"account": self.values["seller"],
                          "recipient": self.values["seller"],
                          "amount": self.values["expected_amount"]}}]


class _Contract:
    def __init__(self, values):
        self.functions = _Functions(values)
        self.events = type("Events", (), {
            "WithdrawnTo": lambda _: _Event(values),
        })()


class _FakeChain:
    def __init__(self, values, separator):
        self.values = values
        self.contract = _Contract(values)
        self.token = type("Token", (), {"functions": _TokenFunctions(values)})()
        self.separator = separator
        self.buyer = values["buyer"]
        self.provider = values["seller"]
        self.contract_address = "0x" + "11" * 20
        self.token_address = "0x" + "22" * 20
        eth = type("Eth", (), {
            "get_block": lambda _, block: {"timestamp": 2_000_000_000},
            "contract": lambda _, address, abi: self.contract,
        })()
        self.w3 = type("W3", (), {"eth": eth})()
        self.sent = 0
        self.block = None
        self.amount = None
        self.values["contract_address"] = self.contract_address

    def _send(self, fn):
        self.sent += 1
        self.values["credit"] = 0
        self.values["balance"] += self.values["expected_amount"]
        self.values["nonce"] += 1
        self.amount = self.values["expected_amount"]
        self.block = 1234
        return "0x" + "ab" * 32, {
            "status": 1, "blockNumber": self.block,
            "transactionHash": bytes.fromhex("ab" * 32),
        }


@pytest.fixture
def payout_case(monkeypatch):
    seller_key = PrivateKey(b"s" * 32)
    buyer_key = PrivateKey(b"b" * 32)
    seller = address_from_privkey(seller_key)
    buyer = address_from_privkey(buyer_key)
    monkeypatch.setattr(qwen_payout, "SELLER", seller)
    monkeypatch.setattr(qwen_payout, "BUYER", buyer)
    separator = domain_separator(84532, "0x" + "11" * 20)
    values = {
        "credit": 73,
        "nonce": 9,
        "balance": 1200,
        "expected_amount": 73,
        "simulation_amount": 73,
        "seller": seller,
        "buyer": buyer,
        "simulation_sender": None,
    }
    values["digest"] = lambda account, recipient, nonce, deadline: withdraw_to_digest(
        separator, account, recipient, nonce, deadline
    )
    chain = _FakeChain(values, separator)
    calls = []

    def factory(key, provider):
        calls.append((key, provider))
        return chain

    return seller_key, buyer_key, seller, buyer, values, chain, calls, factory


def test_withdrawal_digest_is_bound_to_seller_as_account_and_recipient(payout_case):
    seller_key, buyer_key, seller, buyer, values, chain, calls, factory = payout_case
    result = execute_payout(73, seller_key=seller_key, buyer_key=buyer_key, chain_factory=factory)
    assert result == {"tx": "0x" + "ab" * 32, "block": 1234, "amount": 73}
    account, recipient, nonce, deadline, signature = chain.contract.functions.signature_call
    assert account == recipient == seller
    assert nonce == 9 and deadline == 2_000_000_120
    assert values["simulation_sender"] == buyer
    assert qwen_payout.verify_withdraw_to_request(
        chain.separator, seller, seller, nonce, deadline, signature
    )
    assert values["balance"] == 1273 and values["credit"] == 0
    assert chain.sent == 1 and calls == [(buyer_key, seller)]


def test_expected_amount_must_equal_existing_credit_before_signing(payout_case):
    seller_key, buyer_key, seller, buyer, values, chain, calls, factory = payout_case
    with pytest.raises(PayoutError, match="credit_does_not_match_expected_amount"):
        execute_payout(72, seller_key=seller_key, buyer_key=buyer_key, chain_factory=factory)
    assert calls == [(buyer_key, seller)]
    assert chain.sent == 0 and chain.contract.functions.signature_call is None


def test_onchain_digest_must_match_local_withdrawal_digest(payout_case):
    seller_key, buyer_key, seller, buyer, values, chain, calls, factory = payout_case
    values["digest"] = lambda account, recipient, nonce, deadline: b"\x00" * 32
    with pytest.raises(PayoutError, match="withdrawal_digest_mismatch"):
        execute_payout(73, seller_key=seller_key, buyer_key=buyer_key, chain_factory=factory)
    assert chain.sent == 0 and chain.contract.functions.signature_call is None


@pytest.mark.parametrize("role", ["seller", "buyer"])
def test_key_ownership_must_match_pinned_role_before_chain_use(payout_case, role):
    seller_key, buyer_key, seller, buyer, values, chain, calls, factory = payout_case
    if role == "seller":
        seller_key = PrivateKey(b"x" * 32)
    else:
        buyer_key = PrivateKey(b"x" * 32)
    with pytest.raises(PayoutError, match="key_address_mismatch"):
        execute_payout(73, seller_key=seller_key, buyer_key=buyer_key, chain_factory=factory)
    assert calls == [] and chain.sent == 0


def test_recipient_balance_delta_must_equal_credit(payout_case):
    seller_key, buyer_key, seller, buyer, values, chain, calls, factory = payout_case
    values["expected_amount"] = 72
    with pytest.raises(PayoutError, match="recipient_balance_delta_mismatch"):
        execute_payout(73, seller_key=seller_key, buyer_key=buyer_key, chain_factory=factory)
    assert chain.sent == 1


def test_load_role_keys_checks_owned_private_files_and_pinned_addresses(tmp_path, monkeypatch):
    seller_key = PrivateKey(b"s" * 32)
    buyer_key = PrivateKey(b"b" * 32)
    monkeypatch.setattr(qwen_payout, "SELLER", address_from_privkey(seller_key))
    monkeypatch.setattr(qwen_payout, "BUYER", address_from_privkey(buyer_key))
    private_dir = tmp_path / "private"
    private_dir.mkdir(mode=0o700)
    (private_dir / "seller").write_bytes(seller_key.secret)
    (private_dir / "buyer").write_bytes(buyer_key.secret)
    private_dir.chmod(0o700)
    (private_dir / "seller").chmod(0o600)
    (private_dir / "buyer").chmod(0o600)
    loaded_seller, loaded_buyer = load_role_keys(private_dir)
    assert loaded_seller.secret == seller_key.secret
    assert loaded_buyer.secret == buyer_key.secret


def test_load_role_keys_rejects_publicly_readable_key(tmp_path, monkeypatch):
    seller_key = PrivateKey(b"s" * 32)
    buyer_key = PrivateKey(b"b" * 32)
    monkeypatch.setattr(qwen_payout, "SELLER", address_from_privkey(seller_key))
    monkeypatch.setattr(qwen_payout, "BUYER", address_from_privkey(buyer_key))
    private_dir = tmp_path / "private"
    private_dir.mkdir(mode=0o700)
    (private_dir / "seller").write_bytes(seller_key.secret)
    (private_dir / "buyer").write_bytes(buyer_key.secret)
    private_dir.chmod(0o700)
    (private_dir / "seller").chmod(0o644)
    (private_dir / "buyer").chmod(0o600)
    with pytest.raises(PayoutError, match="unsafe_private_key_permissions"):
        load_role_keys(private_dir)


@pytest.mark.parametrize("amount", [0, -1, 2001, True])
def test_expected_amount_must_be_within_public_cli_limit(payout_case, amount):
    seller_key, buyer_key, seller, buyer, values, chain, calls, factory = payout_case
    with pytest.raises(PayoutError, match="expected_amount_out_of_range"):
        execute_payout(amount, seller_key=seller_key, buyer_key=buyer_key, chain_factory=factory)
    assert calls == [] and chain.sent == 0
