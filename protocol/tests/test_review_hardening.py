"""Regressions for the December 2026 system review."""

from __future__ import annotations

import dataclasses
import importlib.util
from pathlib import Path
import sys
import time
import types
from types import SimpleNamespace
from unittest import mock

import pytest

from timp.buyer import make_dcap_tdx_attestation_verifier, verify_dcap_tdx_attestation
from timp.client import QuotePriceError, TimpClient, TimpClientError, TimpConfig, _is_failover_error
from timp.keeper import KeeperService, KeeperTxPausedError, PendingTxConflictError, _estimate_entry_gas
from timp.registry import ProviderEntry, _verify_measurement_allowlist

from tests.test_audit_round5 import TestAuditRound5
from tests.test_sdk_cli_mcp import MODEL_ID, _live_stack

CONTRACT = "0x3333333333333333333333333333333333333333"
KEEPER_KEY = "0x" + "44" * 32
PROTOCOL = Path(__file__).resolve().parents[1]


def _entry(**kw) -> ProviderEntry:
    base = dict(
        provider_id="p", url="https://p.example", models=["m"], chain_id=8453, contract_address=CONTRACT
    )
    return ProviderEntry(**{**base, **kw})


# --- attestation -----------------------------------------------------------


def _all_registers(value: str = "ab" * 48) -> dict[str, str]:
    return {r: value for r in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")}


def test_changed_kernel_register_is_rejected() -> None:
    entry = _entry(**{f"expected_{r}": v for r, v in _all_registers().items()})
    _verify_measurement_allowlist(entry, _all_registers())
    for register in ("rtmr0", "rtmr1", "rtmr2"):
        with pytest.raises(ValueError, match=f"{register} mismatch"):
            _verify_measurement_allowlist(entry, {**_all_registers(), register: "cd" * 48})


def test_mainnet_requires_every_register_and_testnet_does_not() -> None:
    partial = {"expected_mrtd": "ab" * 48, "expected_rtmr3": "ab" * 48}
    with pytest.raises(ValueError, match="missing rtmr0, rtmr1, rtmr2"):
        _verify_measurement_allowlist(_entry(**partial), _all_registers())
    _verify_measurement_allowlist(_entry(**partial, chain_id=84532), _all_registers())


def test_every_register_counts_in_entry_checks() -> None:
    assert TimpClient._entry_has_allowlist(_entry())
    assert not TimpClient._entry_has_allowlist(_entry(chain_id=84532))
    pinned = _entry(chain_id=84532, expected_rtmr1="ab" * 48)
    assert TimpClient._entry_has_allowlist(pinned)
    other = _entry(chain_id=84532, expected_rtmr1="cd" * 48)
    assert TimpClient._entry_cache_key(pinned) != TimpClient._entry_cache_key(other)


def test_unset_registers_stay_out_of_the_signed_payload() -> None:
    assert "expected_rtmr0" not in _entry().to_dict()
    full = _entry(expected_rtmr1="ab" * 48)
    assert ProviderEntry.from_dict(full.to_dict()) == full


def test_flat_policy_needs_both_registers_and_status_is_mandatory() -> None:
    mrtd, rtmr3 = b"\x11" * 48, b"\x22" * 48
    report, nonce, meter, spki = TestAuditRound5()._make_dcap_fixture(mrtd=mrtd, rtmr3=rtmr3)

    def check(policy, status="OK"):
        qvl = types.SimpleNamespace(verify=lambda *_: SimpleNamespace(status=status))
        with mock.patch.dict(sys.modules, {"dcap_qvl": qvl}):
            verify_dcap_tdx_attestation(
                report, nonce, meter, spki, expected_measurements=policy,
                collateral_provider=lambda _q: b"", now=1_700_000_000,
            )

    check({mrtd.hex(), rtmr3.hex()})
    with pytest.raises(ValueError, match="not both"):
        check({mrtd.hex()})
    with pytest.raises(ValueError, match="status rejected"):
        check({mrtd.hex(), rtmr3.hex()}, status=None)


def test_client_refuses_partial_policy_on_mainnet() -> None:
    cfg = TimpConfig(
        rpc_url="http://x", contract_address=CONTRACT, provider_urls=(), private_key=KEEPER_KEY,
        db_path=":memory:",
        attestation_verifier=make_dcap_tdx_attestation_verifier(
            expected_measurements={"mrtd": "ab" * 48, "rtmr3": "ab" * 48}
        ),
    )
    with pytest.raises(ValueError, match="missing rtmr0, rtmr1, rtmr2"):
        TimpClient(cfg, w3=SimpleNamespace(eth=SimpleNamespace(chain_id=8453)))


# --- price -----------------------------------------------------------------


def test_overpriced_quote_fails_over_to_the_next_provider() -> None:
    assert _is_failover_error(QuotePriceError("too expensive"))
    assert not _is_failover_error(ValueError("measurement mismatch"))


def test_quote_above_listed_price_or_buyer_cap_is_not_funded() -> None:
    client = TimpClient.__new__(TimpClient)
    client.config = SimpleNamespace(max_price_per_1m_micro_usdc=2_000_000)
    listed = _entry(price_per_1m_input_micro_usdc=300_000, price_per_1m_output_micro_usdc=1_200_000)

    def quote(*rates):
        return SimpleNamespace(provider_url="https://p.example", rates=rates)

    client._check_quote_price(quote(300_000, 60_000, 1_200_000, 1_200_000), listed)
    with pytest.raises(ValueError, match="visible"):
        client._check_quote_price(quote(300_000, 60_000, 1_200_001, 1), listed)
    with pytest.raises(ValueError, match="cached"):
        client._check_quote_price(quote(1, 300_001, 1, 1), listed)
    client._check_quote_price(quote(2_000_000, 1, 1, 1), None)
    with pytest.raises(ValueError, match="uncached"):
        client._check_quote_price(quote(4_294_967_295, 1, 1, 1), None)


# --- funding ---------------------------------------------------------------


def test_interrupted_open_is_adopted_and_counts_as_locked(tmp_path) -> None:
    with _live_stack() as stack:
        key, addr = stack.fund_buyer(1_000_000)
        cfg = TimpConfig(
            rpc_url=stack.rpc_url, contract_address=stack.channel_contract.address,
            provider_urls=(stack.provider_url,), private_key=key, db_path=tmp_path / "w.db",
            expected_chain_id=31337, budget_micro_usdc=200_000, channel_deadline_sec=600,
            confirmations=1, allow_unverified_dev_attestation=True,
        )
        with TimpClient(cfg) as client:
            def balance() -> int:
                return client._get_usdc_balance()

            before = balance()
            with mock.patch.object(client._wallet, "_wait_for_confirmations", return_value=False):
                with pytest.raises(RuntimeError):
                    client.ensure_channel(MODEL_ID, 1_000)
            deposited = before - balance()
            assert deposited > 0, "the open must have been mined before the failure"
            assert client._committed_budget() == deposited

            channel = client.ensure_channel(MODEL_ID, 1_000)
            assert channel.deposit == deposited
            assert before - balance() == deposited, "retry must not deposit twice"

            # An expired channel counts with what it still holds: here everything, until it is reclaimed.
            with mock.patch("timp.client.time.time", return_value=channel.deadline + 1):
                assert client._committed_budget() == deposited


def _open_but_do_not_adopt(client) -> int:
    before = client._get_usdc_balance()
    with mock.patch.object(client._wallet, "_wait_for_confirmations", return_value=False):
        with pytest.raises(RuntimeError):
            client.ensure_channel(MODEL_ID, 1_000)
    return before - client._get_usdc_balance()


def _client(stack, key, tmp_path) -> TimpClient:
    return TimpClient(
        TimpConfig(
            rpc_url=stack.rpc_url, contract_address=stack.channel_contract.address,
            provider_urls=(stack.provider_url,), private_key=key, db_path=tmp_path / "w.db",
            expected_chain_id=31337, budget_micro_usdc=200_000, channel_deadline_sec=600,
            confirmations=1, allow_unverified_dev_attestation=True,
        )
    )


def test_open_that_looked_unsent_but_mined_never_allows_a_second_deposit(tmp_path) -> None:
    with _live_stack() as stack:
        key, _ = stack.fund_buyer(1_000_000)
        with _client(stack, key, tmp_path) as client:
            start = client._get_usdc_balance()
            deposited = _open_but_do_not_adopt(client)
            intent = client._unfinished_opens()[0]
            client._wallet._update_open_intent(intent.intent_id, status="needs_rebroadcast")

            # The receipt is found, but confirmations are not reached yet.
            with mock.patch.object(client._wallet, "_wait_for_confirmations", return_value=False):
                with mock.patch.object(client._wallet, "_check_onchain_channel_at_anchor", return_value="empty"):
                    with pytest.raises(TimpClientError, match="still pending"):
                        client.ensure_channel(MODEL_ID, 1_000)
            assert client._committed_budget() == deposited

            # It mines after the check but before the new open picks a nonce.
            with mock.patch.object(client, "_settle_earlier_opens", return_value=int(intent.open_nonce)):
                with pytest.raises(RuntimeError, match="may have been mined"):
                    client.ensure_channel(MODEL_ID, 1_000)
            assert start - client._get_usdc_balance() == deposited

            assert client.ensure_channel(MODEL_ID, 1_000).deposit == deposited
            assert start - client._get_usdc_balance() == deposited


def test_unadopted_channel_closed_by_someone_else_is_refunded(tmp_path) -> None:
    with _live_stack() as stack:
        key, _ = stack.fund_buyer(1_000_000)
        with _client(stack, key, tmp_path) as client:
            start = client._get_usdc_balance()
            deposited = _open_but_do_not_adopt(client)
            intent = client._unfinished_opens()[0]
            w3 = client._w3
            w3.provider.make_request("evm_increaseTime", [700])
            w3.provider.make_request("evm_mine", [])
            tx = stack.channel_contract.functions.close(intent.expected_channel_id).transact(
                {"from": w3.eth.accounts[0]}
            )
            assert w3.eth.wait_for_transaction_receipt(tx).status == 1
            w3.provider.make_request("evm_mine", [])

            result = client.reclaim()
            assert result.errors == []
            assert result.withdrawn_micro_usdc == deposited
            assert client._get_usdc_balance() == start
            assert client._unfinished_opens() == []
            # Only the node's clock passed the deadline, so the deposit still counts until the local one does.
            assert client._committed_budget() == deposited
            with mock.patch("time.time", return_value=time.time() + 700):
                assert client._committed_budget() == 0


def test_reclaim_continues_when_an_earlier_open_is_unresolved(tmp_path) -> None:
    with _live_stack() as stack:
        key, _ = stack.fund_buyer(1_000_000)
        with _client(stack, key, tmp_path) as client:
            channel = client.ensure_channel(MODEL_ID, 1_000)
            client._w3.provider.make_request("evm_increaseTime", [700])
            client._w3.provider.make_request("evm_mine", [])
            with mock.patch.object(client, "_settle_earlier_opens", side_effect=TimpClientError("pending")):
                result = client.reclaim()
            assert result.errors == ["earlier opens: pending"]
            assert result.withdrawn_micro_usdc == channel.deposit


def test_background_resume_never_sends_an_unsent_open(tmp_path) -> None:
    with _live_stack() as stack:
        key, _ = stack.fund_buyer(1_000_000)
        cfg = TimpConfig(
            rpc_url=stack.rpc_url, contract_address=stack.channel_contract.address,
            provider_urls=(stack.provider_url,), private_key=key, db_path=tmp_path / "w.db",
            expected_chain_id=31337, budget_micro_usdc=200_000, confirmations=1,
            allow_unverified_dev_attestation=True,
        )
        with TimpClient(cfg) as client:
            with mock.patch.object(client._wallet, "_ensure_erc20_allowance", side_effect=RuntimeError("rpc")):
                with pytest.raises(RuntimeError):
                    client.ensure_channel(MODEL_ID, 1_000)
            before = client._get_usdc_balance()
            assert client._committed_budget() == 0
            summary = client._wallet.resume_open_intents(client._w3, confirmations=0, track_only=True)
            assert summary["pending"] == 1
            assert client._get_usdc_balance() == before


# --- keeper ----------------------------------------------------------------


class _Fn:
    def __init__(self, data: bytes) -> None:
        self.address, self.data = CONTRACT, data

    def build_transaction(self, params):
        return dict(params)


def _keeper(pending_nonce: int):
    from web3.exceptions import TimeExhausted

    sent: list[dict] = []

    def sign(built, _pk):
        sent.append(dict(built))
        return SimpleNamespace(raw_transaction=b"\x01")

    eth = SimpleNamespace(
        chain_id=8453,
        max_priority_fee=1_000_000,
        get_block=lambda _i: {
            "baseFeePerGas": 1_000_000_000, "timestamp": int(time.time()), "number": 1, "hash": b"\x99" * 32
        },
        get_transaction_count=lambda _a, tag="pending": 7 if tag == "latest" else pending_nonce,
        get_transaction_receipt=lambda _h: None,
        send_raw_transaction=lambda _raw: len(sent).to_bytes(32, "big"),
        wait_for_transaction_receipt=mock.Mock(side_effect=TimeExhausted("timed out")),
        account=SimpleNamespace(sign_transaction=sign),
    )
    keeper = KeeperService(
        SimpleNamespace(eth=eth), SimpleNamespace(address=CONTRACT), sender=None,
        private_key=KEEPER_KEY, max_fee_bumps=0, tx_receipt_timeout_sec=0.01,
    )
    return keeper, sent, TimeExhausted


@pytest.mark.parametrize("pending_nonce,bumped", [(8, True), (7, False)])
def test_stuck_tx_is_replaced_at_the_same_nonce(pending_nonce: int, bumped: bool) -> None:
    keeper, sent, TimeExhausted = _keeper(8)
    keeper.w3.eth.get_transaction_count = lambda _a, tag="pending": 7
    with pytest.raises(TimeExhausted):
        keeper._broadcast_tx(_Fn(b"\xaa"), 200_000)
    keeper.w3.eth.get_transaction_count = (
        lambda _a, tag="pending": 7 if tag == "latest" else pending_nonce
    )
    with pytest.raises(PendingTxConflictError):
        keeper._broadcast_tx(_Fn(b"\xbb"), 200_000)
    assert len(sent) == 1

    keeper._inflight_tx = dataclasses.replace(keeper._inflight_tx, created_at=time.time() - 301)
    with pytest.raises(TimeExhausted):
        keeper._broadcast_tx(_Fn(b"\xbb"), 200_000)
    assert [tx["nonce"] for tx in sent] == [7, 7]
    if bumped:
        assert sent[1]["maxFeePerGas"] >= sent[0]["maxFeePerGas"] * 1.25
    else:
        assert sent[1]["maxFeePerGas"] == sent[0]["maxFeePerGas"]


def test_unchanged_stuck_batch_resumes_and_refused_replacement_keeps_the_old_tx() -> None:
    keeper, sent, TimeExhausted = _keeper(8)
    keeper.w3.eth.get_transaction_count = lambda _a, tag="pending": 7
    with pytest.raises(TimeExhausted):
        keeper._broadcast_tx(_Fn(b"\xaa"), 200_000)
    keeper.w3.eth.get_transaction_count = lambda _a, tag="pending": 7 if tag == "latest" else 8
    with pytest.raises(KeeperTxPausedError):
        keeper._broadcast_tx(_Fn(b"\xaa"), 200_000)
    keeper._inflight_tx = dataclasses.replace(keeper._inflight_tx, created_at=time.time() - 301)
    old = keeper._inflight_tx

    accept = keeper.w3.eth.send_raw_transaction
    keeper.w3.eth.send_raw_transaction = mock.Mock(side_effect=ValueError("insufficient funds for gas"))
    with pytest.raises(ValueError, match="insufficient funds"):
        keeper._broadcast_tx(_Fn(b"\xbb"), 200_000)
    assert keeper._inflight_tx == old

    keeper.w3.eth.send_raw_transaction = accept
    with pytest.raises(TimeExhausted):
        keeper._broadcast_tx(_Fn(b"\xaa"), 200_000)
    assert sent[-1]["nonce"] == 7 and sent[-1]["maxFeePerGas"] > old.max_fee


def test_dropped_batch_is_sent_again_at_todays_fees_without_a_bump() -> None:
    keeper, sent, TimeExhausted = _keeper(7)
    with pytest.raises(TimeExhausted):
        keeper._broadcast_tx(_Fn(b"\xaa"), 200_000)
    # Sent at the fee cap; then the node dropped it and the base fee fell.
    keeper.max_fee_per_gas_wei = sent[0]["maxFeePerGas"]
    keeper.w3.eth.get_block = lambda _i: {
        "baseFeePerGas": 100_000_000, "timestamp": int(time.time()), "number": 2, "hash": b"\x99" * 32
    }
    keeper._inflight_tx = dataclasses.replace(keeper._inflight_tx, created_at=time.time() - 301)
    with pytest.raises(TimeExhausted):
        keeper._broadcast_tx(_Fn(b"\xaa"), 200_000)
    assert [tx["nonce"] for tx in sent] == [7, 7]
    assert sent[1]["maxFeePerGas"] < sent[0]["maxFeePerGas"]
    assert keeper._inflight_tx.bump_count == 0


def test_entry_gas_matches_the_formula_checked_against_the_contract() -> None:
    # Same numbers as testKeeperBatchGasSettlesEveryRow in DeliveryChannel.t.sol; change both together.
    env = SimpleNamespace(encrypted=b"x" * 32_768, voucher_sig=b"v" * 65, witness_sig=b"w" * 65)
    assert _estimate_entry_gas(env) == 280_000 + 32_768 * 32 + 130 * 16


def test_refused_bump_keeps_the_accepted_replacement_and_its_fee() -> None:
    keeper, sent, TimeExhausted = _keeper(8)
    keeper.w3.eth.get_transaction_count = lambda _a, tag="pending": 7
    with pytest.raises(TimeExhausted):
        keeper._broadcast_tx(_Fn(b"\xaa"), 200_000)
    keeper.w3.eth.get_transaction_count = lambda _a, tag="pending": 7 if tag == "latest" else 8
    keeper._inflight_tx = dataclasses.replace(keeper._inflight_tx, created_at=time.time() - 301)
    keeper.max_fee_bumps = 1

    # The replacement is accepted and times out, then its fee bump is refused.
    accept = keeper.w3.eth.send_raw_transaction
    refuse = ValueError("insufficient funds for gas")
    keeper.w3.eth.send_raw_transaction = mock.Mock(side_effect=[b"\x0b" * 32, refuse])
    with pytest.raises(ValueError, match="insufficient funds"):
        keeper._broadcast_tx(_Fn(b"\xbb"), 200_000)
    kept = keeper._inflight_tx
    assert kept.calldata_hash == keeper._compute_calldata_hash(_Fn(b"\xbb"))
    assert kept.tx_hashes[-1] == "0x" + "0b" * 32
    assert kept.max_fee == sent[1]["maxFeePerGas"]

    # Further refused bumps of the same batch do not raise the recorded fee.
    keeper.w3.eth.send_raw_transaction = mock.Mock(side_effect=refuse)
    for _ in range(3):
        with pytest.raises(ValueError, match="insufficient funds"):
            keeper._broadcast_tx(_Fn(b"\xbb"), 200_000)
    assert keeper._inflight_tx == kept
    keeper.w3.eth.send_raw_transaction = accept


# --- Phala compose ---------------------------------------------------------


def _render():
    spec = importlib.util.spec_from_file_location("render_compose", PROTOCOL / "enclave/render_compose.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    "name", ["docker-compose.gpu-tdx.yml", "docker-compose.gpu-tdx-dual.yml", "docker-compose.dstack.yml"]
)
def test_rendered_compose_leaves_only_secrets_unmeasured(name: str) -> None:
    module = _render()
    text = (PROTOCOL / "enclave" / name).read_text()
    env = {
        n: ("ghcr.io/x/y@sha256:" + "ab" * 32 if n.endswith("IMAGE") else "1")
        for n, kind, _ in module._PLACEHOLDER.findall(text)
        if kind != "-" and n not in module.SECRETS
    }
    body = "\n".join(l for l in module.render(text, env).splitlines() if not l.lstrip().startswith("#"))
    assert {m[0] for m in module._PLACEHOLDER.findall(body)} <= module.SECRETS
    env[next(n for n in env if n.endswith("IMAGE"))] = "ghcr.io/x/y:latest"
    with pytest.raises(ValueError, match="pinned by @sha256"):
        module.render(text, env)


@pytest.mark.parametrize("value", ["$IMAGE", "${VAR-x}", "${lower}", "${A:-${B}}"])
def test_render_rejects_placeholders_it_cannot_fill(value: str) -> None:
    with pytest.raises(ValueError):
        _render().render(f"services:\n  a:\n    command: {value}\n", {})
