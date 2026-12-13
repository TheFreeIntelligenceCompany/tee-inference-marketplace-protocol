"""Seller-direct payout regressions using synthetic keys and a fake chain."""

from __future__ import annotations

import pytest
from coincurve import PrivateKey

import qwen_payout
from qwen_payout import PayoutError, execute_payout, load_seller_key
from timp.wire import address_from_privkey


class _Call:
    def __init__(self, values, result=None):
        self.values = values
        self.result = result

    def call(self, tx=None):
        if tx is not None:
            self.values["simulation_sender"] = tx["from"]
        return self.result


class _Functions:
    def __init__(self, values):
        self.values = values
        self.withdraw_calls = 0

    def credit(self, account):
        return _Call(self.values, self.values["credit"])

    def withdraw(self):
        self.withdraw_calls += 1
        return _Call(self.values)


class _FakeChain:
    def __init__(self, values):
        self.values = values
        self.buyer = values["seller"]
        self.provider = values["seller"]
        self.contract = type("Contract", (), {"functions": _Functions(values)})()
        self.token = type("Token", (), {
            "functions": type("TokenFunctions", (), {
                "balanceOf": lambda _, account: _Call(values, values["balance"]),
            })(),
        })()
        self.sent = 0

    def _send(self, function):
        self.sent += 1
        self.values["credit"] = 0
        self.values["balance"] += self.values["withdrawal_amount"]
        self.values["withdraw_calls_at_send"] = self.contract.functions.withdraw_calls
        return "0x" + "ab" * 32, {
            "status": self.values["receipt_status"],
            "blockNumber": 4321,
            "transactionHash": bytes.fromhex("ab" * 32),
        }


@pytest.fixture
def payout_case(monkeypatch):
    seller_key = PrivateKey(b"s" * 32)
    seller = address_from_privkey(seller_key)
    monkeypatch.setattr(qwen_payout, "SELLER", seller)
    values = {
        "seller": seller,
        "credit": 109,
        "balance": 1200,
        "withdrawal_amount": 109,
        "receipt_status": 1,
        "simulation_sender": None,
        "withdraw_calls_at_send": 0,
    }
    chain = _FakeChain(values)
    calls = []

    def factory(key, provider):
        calls.append((key, provider))
        return chain

    return seller_key, seller, values, chain, calls, factory


def test_seller_direct_withdrawal_uses_only_seller_key_and_matches_credit(payout_case):
    seller_key, seller, values, chain, calls, factory = payout_case
    result = execute_payout(109, seller_key=seller_key, chain_factory=factory)
    assert result == {"tx": "0x" + "ab" * 32, "block": 4321, "amount": 109}
    assert calls == [(seller_key, seller)]
    assert values["simulation_sender"] == seller
    assert values["withdraw_calls_at_send"] == 1
    assert values["credit"] == 0
    assert values["balance"] == 1309
    assert chain.sent == 1


def test_wrong_amount_is_rejected_before_withdraw_or_send(payout_case):
    seller_key, seller, values, chain, calls, factory = payout_case
    with pytest.raises(PayoutError, match="credit_does_not_match_expected_amount"):
        execute_payout(108, seller_key=seller_key, chain_factory=factory)
    assert chain.contract.functions.withdraw_calls == 0
    assert chain.sent == 0


def test_wrong_seller_key_is_rejected_before_chain_use(payout_case):
    _, seller, values, chain, calls, factory = payout_case
    with pytest.raises(PayoutError, match="seller_key_address_mismatch"):
        execute_payout(109, seller_key=PrivateKey(b"x" * 32), chain_factory=factory)
    assert calls == [] and chain.sent == 0


def test_wrong_chain_signer_is_rejected_before_send(payout_case):
    seller_key, seller, values, chain, calls, _ = payout_case

    def factory(key, provider):
        chain.buyer = address_from_privkey(PrivateKey(b"x" * 32))
        return chain

    with pytest.raises(PayoutError, match="chain_role_mismatch"):
        execute_payout(109, seller_key=seller_key, chain_factory=factory)
    assert chain.sent == 0


def test_failed_receipt_is_rejected(payout_case):
    seller_key, seller, values, chain, calls, factory = payout_case
    values["receipt_status"] = 0
    with pytest.raises(PayoutError, match="withdrawal_transaction_failed"):
        execute_payout(109, seller_key=seller_key, chain_factory=factory)
    assert chain.sent == 1


def test_unexpected_balance_delta_is_reported(payout_case):
    seller_key, seller, values, chain, calls, factory = payout_case
    values["withdrawal_amount"] = 108
    with pytest.raises(PayoutError, match="recipient_balance_delta_mismatch"):
        execute_payout(109, seller_key=seller_key, chain_factory=factory)
    assert chain.sent == 1


def test_seller_key_requires_private_owned_mode_0600_file(tmp_path, monkeypatch):
    seller_key = PrivateKey(b"s" * 32)
    monkeypatch.setattr(qwen_payout, "SELLER", address_from_privkey(seller_key))
    private_dir = tmp_path / "private"
    private_dir.mkdir(mode=0o700)
    key_path = private_dir / "seller"
    key_path.write_bytes(seller_key.secret)
    private_dir.chmod(0o700)
    key_path.chmod(0o600)
    assert load_seller_key(private_dir).secret == seller_key.secret
    assert not (private_dir / "buyer").exists()


def test_publicly_readable_seller_key_is_rejected(tmp_path, monkeypatch):
    seller_key = PrivateKey(b"s" * 32)
    monkeypatch.setattr(qwen_payout, "SELLER", address_from_privkey(seller_key))
    private_dir = tmp_path / "private"
    private_dir.mkdir(mode=0o700)
    key_path = private_dir / "seller"
    key_path.write_bytes(seller_key.secret)
    private_dir.chmod(0o700)
    key_path.chmod(0o644)
    with pytest.raises(PayoutError, match="unsafe_private_key_permissions"):
        load_seller_key(private_dir)
