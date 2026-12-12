"""Exercise the client, wallet and local provider together, without funded RPCs."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

import test_dx_streaming_registry as dx
import timp.client as client_module
from keeper.runner import _KeeperTelemetry
from timp.client import InsufficientBudgetError, ProviderInferenceError, TimpClient, TimpConfig
from timp.keeper import SettledJob, SettlementReport
from timp.registry import ProviderEntry, ProviderRegistry
from timp.wire import compute_worst_case_ceiling

MESSAGES = [{"role": "user", "content": "Synthetic retry check"}]
CEILING = compute_worst_case_ceiling(MESSAGES, 24, dx.RATES)


def config(tmp_path, *providers, budget=CEILING, registry=None):
    return TimpConfig(
        rpc_url="http://127.0.0.1:8545",
        contract_address=dx.CONTRACT_ADDR,
        provider_urls=tuple(p["base_url"] for p in providers),
        registry=registry,
        private_key="0x" + dx.SigningKey().secret.hex(),
        reader_private_key=bytes(dx.X25519PrivateKey.generate()),
        db_path=tmp_path / "buyer.db",
        allow_insecure_http=True,
        allow_unverified_dev_attestation=True,
        confirmations=0,
        auto_recover_timeout_sec=0,
        budget_micro_usdc=budget,
    )


@pytest.mark.parametrize("drop_after_commit", [False, True])
def test_failover_keeps_one_billable_job(tmp_path, drop_after_commit):
    with dx._start_provider(tmp_path, "first") as a, dx._start_provider(tmp_path, "second") as b:
        providers = (a, b)
        registry = ProviderRegistry.from_entries([
            ProviderEntry(provider_id=f"p{i}", url=p["base_url"], models=[dx.MODEL_ID],
                          chain_id=dx.CHAIN_ID, contract_address=dx.CONTRACT_ADDR, priority=i + 1)
            for i, p in enumerate(providers)
        ])
        cfg = config(tmp_path, registry=registry, budget=100_000)
        with TimpClient(cfg, w3=dx._FakeWeb3()) as c:
            dx._bind_auto_open(c, {p["base_url"]: p["verifier"] for p in providers})

            def send():
                return c.chat(dx.MODEL_ID, MESSAGES, max_tokens=24, idempotency_key="retry")

            if drop_after_commit:
                infer = client_module.default_provider_infer

                def lose_response(url, *args, **kwargs):
                    response = infer(url, *args, **kwargs)
                    if url == a["base_url"]:
                        raise TimeoutError("lost response after commit")
                    return response

                with patch.object(client_module, "default_provider_infer", side_effect=lose_response):
                    with pytest.raises(ProviderInferenceError) as exc:
                        send()
                    assert exc.value.ambiguous_commitment
            else:
                quote = c._fetch_provider_quote

                def miss_first_quote(url, **kwargs):
                    if url == a["base_url"]:
                        raise TimeoutError("no quote")
                    return quote(url, **kwargs)

                with patch.object(c, "_fetch_provider_quote", side_effect=miss_first_quote):
                    first = send()
                assert first.provider_url == b["base_url"]
                assert send().job_id_hex == first.job_id_hex
            counts = [len(p["server"].service.journal.get_outbox(include_settled=False)) for p in providers]
            assert counts == ([1, 0] if drop_after_commit else [0, 1])


def test_open_budget_atomic_across_clients_and_unfinished_intents(tmp_path):
    with dx._start_provider(tmp_path, "a") as a, dx._start_provider(tmp_path, "b") as b:
        cfg = config(tmp_path, a, b, budget=1000)
        gate = Barrier(2, timeout=5)

        def open_one(c, provider):
            # Let both clients size a deposit before either journals it.
            c._get_usdc_balance = lambda: (gate.wait(), 10000)[1]
            c.w3.eth.get_transaction_count = Mock(side_effect=TimeoutError("RPC interrupted"))
            try:
                c.ensure_channel(dx.MODEL_ID, 100, provider_url=provider["base_url"])
            except (InsufficientBudgetError, TimeoutError) as exc:
                return type(exc)

        with TimpClient(cfg, w3=dx._FakeWeb3()) as first, TimpClient(cfg, w3=dx._FakeWeb3()) as second:
            with ThreadPoolExecutor(2) as pool:
                outcomes = list(pool.map(open_one, (first, second), (a, b)))
            assert outcomes.count(TimeoutError) == 1
            assert outcomes.count(InsufficientBudgetError) == 1
            intents = first.wallet.list_open_intents()
            assert [i.deposit for i in intents] == [1000]

        with TimpClient(cfg, w3=dx._FakeWeb3()) as restarted:
            with pytest.raises(InsufficientBudgetError):
                restarted.ensure_channel(dx.MODEL_ID, 100, provider_url=a["base_url"])
            restarted.wallet._update_open_intent(intents[0].intent_id, status="failed")
            dx._bind_auto_open(restarted, {a["base_url"]: a["verifier"]})
            assert restarted.ensure_channel(dx.MODEL_ID, 100).deposit == 1000


def stream(c):
    return list(c.chat_stream(dx.MODEL_ID, MESSAGES, max_tokens=24, idempotency_key="stream"))


def test_cached_stream_needs_no_fresh_capacity(tmp_path):
    with dx._start_provider(tmp_path, "one") as p, TimpClient(config(tmp_path, p), w3=dx._FakeWeb3()) as c:
        dx._bind_auto_open(c, {p["base_url"]: p["verifier"]})
        original = stream(c)
        with patch.object(c, "ensure_channel", side_effect=AssertionError("unexpected funding")):
            replay = stream(c)
        assert replay[-1]["timp"]["job_id"] == original[-1]["timp"]["job_id"]
        assert len(p["server"].service.journal.get_outbox(include_settled=False)) == 1


def test_stream_replay_after_missing_final_frame_and_provider_cache_eviction(tmp_path):
    with dx._start_provider(tmp_path, "one") as p, TimpClient(config(tmp_path, p), w3=dx._FakeWeb3()) as c:
        dx._bind_auto_open(c, {p["base_url"]: p["verifier"]})
        service = p["server"].service
        seen = []

        def lose_receipt(url, payload, **kwargs):
            for chunk in service.handle_infer_stream(payload, idempotency_key=kwargs["idempotency_key"]):
                if "timp" in chunk:
                    return
                seen.append(chunk)
                yield chunk

        with patch("timp.buyer.default_provider_infer_stream", side_effect=lose_receipt):
            with pytest.raises(ProviderInferenceError, match="without a valid TIMP delivery receipt"):
                stream(c)
        service._stream_replay_cache.clear()
        replay = stream(c)

        def text(chunks):
            return "".join(ch["choices"][0]["delta"].get("content", "") for ch in chunks)

        assert text(replay) == text(seen) != ""
        assert replay[-1]["timp"]["actual_charge"] > 0
        assert len(service.journal.get_outbox(include_settled=False)) == 1


@pytest.mark.parametrize("refresh", ["status", "funding"])
def test_confirmed_charge_releases_unused_reservation(tmp_path, refresh):
    with dx._start_provider(tmp_path, "one") as p, TimpClient(config(tmp_path, p), w3=dx._FakeWeb3()) as c:
        dx._bind_auto_open(c, {p["base_url"]: p["verifier"]})
        charge = stream(c)[-1]["timp"]["actual_charge"]
        assert 0 < charge < CEILING
        channel, = c.wallet.list_channels()
        eth = c.w3.eth
        eth.block_number = 100
        eth.get_block = Mock(return_value={"number": 100, "timestamp": 100, "hash": b"g" * 32})
        paid = SimpleNamespace(
            functions=SimpleNamespace(paidJob=lambda *args: dx._FakeCall(True)),
            events=SimpleNamespace(Delivered=object()),
        )
        original = eth.contract
        eth.contract = lambda address, abi: paid if address == dx.CONTRACT_ADDR else original(address, abi)
        with patch("timp.buyer.get_logs_chunked", side_effect=TimeoutError("logs unavailable")):
            assert c.status().total_remaining_micro_usdc == 0
        with patch("timp.buyer.get_logs_chunked", return_value=[{"args": {"amount": charge}}]):
            if refresh == "funding":
                assert c.ensure_channel(dx.MODEL_ID, 1).channel_id == channel.channel_id
            else:
                assert c.status().total_remaining_micro_usdc == CEILING - charge
        assert c.wallet.channel_capacity(channel.channel_id) == CEILING - charge


def test_keeper_groups_confirmed_jobs_by_transaction():
    t = _KeeperTelemetry(chain_id=31337, contract_address="test", keeper_address="test",
                         provider_urls=[], registry_url=None)
    a, b, failed = (bytes([i]) * 32 for i in range(3))
    jobs = [SettledJob(a, bytes([i]) * 32, amount, b, tx)
            for i, (tx, amount) in enumerate([(a, 7), (a, 11), (b, 3)])]
    report = SettlementReport(tx_hashes=[a, b, failed], delivered=jobs)
    web3 = Mock()
    web3.eth.get_transaction_receipt.side_effect = [
        {"blockNumber": 10, "gasUsed": n} for n in (200, 160, 50)
    ]
    t.record_cycle(report, web3=web3)
    snapshot = t.snapshot()
    m = snapshot["metrics"]
    assert (m["jobs_settled"], m["total_charge_micro_usdc"]) == (3, 21)
    assert m["batches_settled"] == 2
    assert m["avg_gas_per_job"] == 120
    assert sorted(r["jobs_in_transaction"] for r in snapshot["recent_settlements"]) == [1, 2]
