"""Provider and keeper stories of spec/STORIES.md: outages, planned stops, restarts and new versions."""

from __future__ import annotations

from collections.abc import Iterator
import dataclasses
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import threading
import time
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from eth_account import Account
from eth_account.messages import encode_defunct
import pytest
from web3 import Web3

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL / "scripts"), str(PROTOCOL / "tests")]

import market_simulator  # noqa: E402
from market_simulator import OUTBOX_TOKEN, LocalMarket, Provider, local_market  # noqa: E402
from test_keeper_economics import _EconomicsHarness  # noqa: E402
from test_streaming_sse import _streaming_stack  # noqa: E402

from timp import client as client_module  # noqa: E402
from timp import keeper as keeper_module  # noqa: E402
from timp import market as market_module  # noqa: E402
from timp import provider as provider_module  # noqa: E402
from timp.keeper import KeeperConfig, KeeperService  # noqa: E402
from timp.market import MarketPolicy  # noqa: E402
from timp.provider import AdmissionJournal, ProviderError  # noqa: E402
from timp.wire import ChannelTerms, canonical_request_job_id, envelope_to_dict, voucher_to_dict  # noqa: E402

ASK = [{"role": "user", "content": "hello"}]


@pytest.fixture
def alone() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


def _chat(client: Any, market: LocalMarket, **options: Any) -> Any:
    return client.chat(market.model, ASK, max_tokens=16, **options)


def _advance(market: LocalMarket, seconds: int) -> None:
    market.w3.provider.make_request("evm_increaseTime", [seconds])
    market.w3.provider.make_request("evm_mine", [])


# --- A short outage loses nothing ----------------------------------------------------------------


def test_keeper_outage_of_an_hour_loses_nothing(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    charge = _chat(alone.buyer(), alone).charge_micro_usdc
    _advance(alone, 3_600)
    report = alone.settle(item)
    assert (report.settled_count, report.total_amount) == (1, charge)


def test_old_channel_is_replaced_at_half_of_its_life(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    first = _chat(client, alone).channel_id_hex
    assert _chat(client, alone).channel_id_hex == first
    with mock.patch.object(client_module.time, "time", return_value=time.time() + 3_700):
        assert client._find_usable_channel(alone.model, 1) is None
        # The first deposit can use up the budget. Then the older channel still gives an answer.
        budget = client.config.budget_micro_usdc
        object.__setattr__(client.config, "budget_micro_usdc", client._committed_budget() + 1)
        assert "0x" + client.ensure_channel(alone.model, 2, provider_url=item.url).channel_id.hex() == first
        object.__setattr__(client.config, "budget_micro_usdc", budget)
        assert "0x" + client.ensure_channel(alone.model, 2, provider_url=item.url).channel_id.hex() != first


def test_crash_does_not_block_a_deposit_until_the_authorization_ends(tmp_path: Path) -> None:
    path, channel, job = tmp_path / "jobs.db", b"\x01" * 32, b"\x02" * 32
    buyer = "0x" + "11" * 20
    terms = ChannelTerms(buyer, buyer, b"\x09" * 32, 2**40, (1, 1, 1, 1))
    crashed = AdmissionJournal(path)
    crashed.reserve(channel=channel, job=job, buyer=buyer, terms=terms, confirmed_deposit=100,
                    confirmed_spent=0, ceiling=100, valid_until=2**40)  # fmt: skip
    crashed.close()
    env = {"TIMP_JOURNAL_PATH": str(path), "TIMP_PROVIDER_ADDRESS": buyer}

    def reserved() -> int:
        with AdmissionJournal(path) as journal:
            return journal.channel_summary(channel)["reserved_ceiling"]  # type: ignore[index]

    with socket.create_server(("127.0.0.1", 0)) as busy:
        env |= {"TIMP_HOST": "127.0.0.1", "TIMP_PORT": str(busy.getsockname()[1])}
        with mock.patch.dict(os.environ, env), pytest.raises(OSError):
            provider_module.main()
        assert reserved() == 100, "the process that has the port still works on this job"
    with mock.patch.dict(os.environ, env), mock.patch.object(provider_module.ProviderServer, "serve_forever"):
        provider_module.main()
    assert reserved() == 0


@pytest.mark.parametrize("rule", [{"min_batch_size": 3}, {"max_gas_cost_wei": 1}, {"min_batch_value_micro_usdc": 10**9}])
def test_hold_rules_end_long_before_the_deadline(rule: dict[str, int]) -> None:
    harness = _EconomicsHarness()
    keeper = harness.make_keeper(config=KeeperConfig(**rule))
    job, clock = harness.make_envelope(charge_micro_usdc=100, expires_in_sec=7_200), [0.0]
    with mock.patch.object(keeper, "_monotonic_now", side_effect=lambda: clock[0]):
        assert keeper.settle_once(envelopes=[job]).deferred_count == 1
        clock[0] = 899.0
        assert keeper.settle_once(envelopes=[job]).deferred_count == 1
        clock[0] = 900.0
        assert keeper.settle_once(envelopes=[job]).settled_count == 1


# --- A provider stops safely -----------------------------------------------------------------------


def _signature(item: Provider, meter: str | None = None, account: Any = None) -> str:
    text = f"TIMP drain {meter or item.service.signer.address}"
    return Web3.to_hex(Account.sign_message(encode_defunct(text=text), (account or item.account).key).signature)


def _ask(market: LocalMarket, item: Provider, method: str, path: str, **options: Any) -> dict[str, Any]:
    return market_module._ask_machine(market.policy, item.url, item.server.tls_pubkey_sha256.hex(), method, path, **options)


def test_only_the_payee_can_drain(alone: LocalMarket) -> None:
    item = alone.provider()
    stranger = Account.create()
    for signature in (None, 7, "0x", "0x" + "00" * 65, _signature(item, account=stranger), _signature(item, meter=stranger.address)):
        for auth in (None, f"Bearer {OUTBOX_TOKEN}"):
            with pytest.raises(RuntimeError, match="HTTP 403"):
                _ask(alone, item, "POST", "/v1/drain", body={"signature": signature}, auth=auth)
    assert not item.service.draining
    for auth in (None, "Bearer wrong", f"TIMP-Drain {_signature(item, account=stranger)}"):
        with pytest.raises(RuntimeError, match="HTTP 40[13]"):
            _ask(alone, item, "GET", "/v1/drain", auth=auth)
    for auth in (f"Bearer {OUTBOX_TOKEN}", f"TIMP-Drain {_signature(item)}"):
        assert _ask(alone, item, "GET", "/v1/drain", auth=auth) == {
            "draining": False, "running_requests": 0, "unsettled_jobs": 0, "unsettled_micro_usdc": 0, "safe_to_stop": False,
            "lost_jobs": 0, "lost_micro_usdc": 0, "first_deadline": None,
        }  # fmt: skip
    old = _signature(item)
    assert _ask(alone, item, "POST", "/v1/drain", body={"signature": old})["safe_to_stop"] is True
    item.stop()
    item.start()
    with pytest.raises(RuntimeError, match="HTTP 403"):
        _ask(alone, item, "POST", "/v1/drain", body={"signature": old})
    assert not item.service.draining


def test_daily_key_drains_until_the_owner_replaces_it(
    alone: LocalMarket, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    item = alone.provider()
    (old, old_file), (new, new_file) = alone.wallet(), alone.wallet()
    command = ("drain", item.url, "--policy", str(alone.policy_file))
    assert item.cli("daily-key", old.address) == 0
    status = lambda account: _ask(alone, item, "GET", "/v1/drain", auth=f"TIMP-Drain {_signature(item, account=account)}")  # noqa: E731
    assert status(old)["draining"] is False
    assert item.cli("daily-key", new.address) == 0
    # The machine asks the chain, so a stolen key is worthless at once, without a restart.
    assert item.cli(*command, key_file=old_file) == 1
    assert "not its daily key" in capsys.readouterr().err
    with pytest.raises(RuntimeError, match="HTTP 403"):
        status(old)
    with pytest.raises(RuntimeError, match="HTTP 403"):
        _ask(alone, item, "POST", "/v1/drain", body={"signature": _signature(item, account=old)})
    assert not item.service.draining

    # A node that does not answer must neither let anybody in nor lock the payee out.
    with monkeypatch.context() as patch:
        patch.setattr(market_module, "daily_key", lambda *_: (_ for _ in ()).throw(OSError("secret-url")))
        for account in (old, new):
            with pytest.raises(RuntimeError, match="HTTP 503") as error:
                _ask(alone, item, "POST", "/v1/drain", body={"signature": _signature(item, account=account)})
            assert "secret-url" not in str(error.value)
        assert status(item.account)["draining"] is False
    assert item.cli(*command, key_file=new_file) == 0
    assert item.service.draining and "safe to stop" in capsys.readouterr().out


def test_drain_command_talks_only_to_the_checked_machine(
    alone: LocalMarket, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    item, other = alone.provider(), alone.provider()
    policy = ("--policy", str(alone.policy_file))
    assert other.cli("drain", item.url, *policy) == 1
    assert "but this key is" in capsys.readouterr().err
    changed = alone.provider(compose_edit=("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS"))
    assert changed.cli("drain", changed.url, *policy) == 1
    assert "TIMP_LOG_PROMPTS" in capsys.readouterr().err
    real = MarketPolicy.check_machine
    monkeypatch.setattr(
        MarketPolicy, "check_machine", lambda *args: dataclasses.replace(real(*args), tls_spki="0x" + "11" * 32)
    )
    assert item.cli("drain", item.url, *policy) == 1
    assert "another TLS key" in capsys.readouterr().err
    assert not any(machine.service.draining for machine in (item, other, changed))


def test_draining_machine_sends_buyers_away_without_a_bad_record(alone: LocalMarket) -> None:
    cheap, normal = alone.provider((200_000, 40_000, 800_000, 800_000)), alone.provider()
    assert cheap.register() == 0
    client = alone.buyer()
    assert _chat(client, alone).provider_url == cheap.url
    assert normal.register() == 0  # This buyer has not seen it yet.
    _ask(alone, cheap, "POST", "/v1/drain", body={"signature": _signature(cheap)})
    before = cheap.service.journal.get_outbox(include_settled=True)
    assert _chat(client, alone).provider_url == normal.url
    assert cheap.service.journal.get_outbox(include_settled=True) == before
    assert client.registry.policy.check_machine(cheap.url, market_module.epoch_nonces(alone.w3)[0])
    _, failures, retry_at = client.registry.history.get(cheap.url)
    assert failures == 1 and retry_at <= time.time(), "as after a restart"


def test_draining_answer_after_the_authorization_counts_as_a_restart(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    _chat(client, alone)
    real = item.service.get_quote

    def drains_after_the_quote(*args: Any, **kwargs: Any) -> Any:
        quote = real(*args, **kwargs)
        item.service.draining = True
        return quote

    item.service.get_quote = drains_after_the_quote  # type: ignore[method-assign]
    with pytest.raises(client_module.ProviderInferenceError, match="draining"):
        _chat(client, alone)
    assert item.service.drain_status()["unsettled_jobs"] == 1, "the second job was not admitted"
    _, failures, retry_at = client.registry.history.get(item.url)
    assert failures == 1 and retry_at <= time.time()
    # A false message is worth no more than that: the buyer comes back at once.
    item.service.draining, item.service.get_quote = False, real  # type: ignore[method-assign]
    assert _chat(client, alone).provider_url == item.url


def test_draining_machine_still_repeats_a_stored_answer() -> None:
    with _streaming_stack() as fx:
        service, wallet, channel = fx["service"], fx["wallet"], fx["channel_id"]
        ask = {"model": service.config.model_id, "messages": ASK, "max_tokens": 16}

        def request() -> dict[str, Any]:
            salt = secrets.token_bytes(32)
            voucher, signature = wallet.authorize_job(
                channel, ceiling=200_000, valid_until=int(time.time()) + 600, job_id=canonical_request_job_id(salt, **ask)
            )
            return {
                **ask, "channel": "0x" + channel.hex(), "voucher": voucher_to_dict(voucher),
                "voucher_sig": "0x" + signature.hex(), "reader_pk": "0x" + wallet.reader_public_key.hex(),
                "request_salt": "0x" + salt.hex(),
            }  # fmt: skip

        first = request()
        answer = list(service.handle_infer_stream(first, idempotency_key="one"))[-1]["timp"]
        running = service.handle_infer_stream(request(), idempotency_key="two")
        service.draining = True
        assert service.drain_status()["running_requests"] == 1
        assert list(service.handle_infer_stream(first, idempotency_key="one"))[-1]["timp"] == answer
        for refused in (lambda: service.handle_infer_stream(request()), lambda: service.handle_infer(request()), service.get_quote):
            with pytest.raises(ProviderError) as caught:
                refused()
            assert (caught.value.status, caught.value.code) == (503, "draining")
        assert list(running)[-1]["timp"], "a running request ends normally"
        status = service.drain_status()
        assert (status["running_requests"], status["unsettled_jobs"], status["safe_to_stop"]) == (0, 2, False)
        assert status["unsettled_micro_usdc"] > 0 and service.get_outbox()["draining"] is True


def test_job_admitted_during_a_status_request_is_not_missed(alone: LocalMarket) -> None:
    service = alone.provider().service
    count = service.journal.unfinished

    def drained_after_counting(now: int | None) -> Any:
        result = count(now)
        service.draining = True
        return result

    service.journal.unfinished = drained_after_counting  # type: ignore[method-assign]
    assert service.drain_status()["safe_to_stop"] is False
    assert service.drain_status()["safe_to_stop"] is True


def test_restart_without_drain_loses_the_unsettled_job(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    _chat(alone.buyer(), alone)
    assert len(item.service.journal.get_outbox()) == 1
    item.stop()
    item.start()
    assert item.service.journal.get_outbox() == []
    assert alone.settle(item).settled_count == 0
    assert alone.channel.functions.credit(item.account.address).call() == 0


# --- One token for each keeper, and lost jobs counted ----------------------------------------------


def _confirm(market: LocalMarket, item: Provider) -> None:
    """Let the machine, which reads one block behind the head, see what the chain holds now."""
    market.w3.provider.make_request("evm_mine", [])
    item.service.verifier.invalidate_anchor_cache()  # type: ignore[attr-defined]
    item.service._last_reconcile_mono = 0.0


def _expire(market: LocalMarket, item: Provider) -> None:
    """Pass the end of every authorization that was signed so far."""
    _advance(market, 8_000)
    _confirm(market, item)


def _status(market: LocalMarket, item: Provider) -> dict[str, Any]:
    return _ask(market, item, "GET", "/v1/drain", auth=f"TIMP-Drain {_signature(item)}")


def test_earnings_shows_money_and_does_not_drain(
    alone: LocalMarket, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """TEST-012."""
    item, client = alone.provider(), alone.buyer()
    assert item.register() == 0
    charge = market_module._usdc(_chat(client, alone).charge_micro_usdc)
    daily, daily_file = alone.wallet()
    assert item.cli("daily-key", daily.address) == 0
    command = ("earnings", item.url, "--policy", str(alone.policy_file))
    capsys.readouterr()
    assert item.cli(*command, key_file=daily_file) == 0
    out = capsys.readouterr().out
    assert f"Unsettled jobs: 1 worth {charge}" in out and "Lost jobs: 0 worth 0.00 USDC" in out
    assert "Uncollected in the payment contract: 0.00 USDC" in out
    assert _chat(client, alone).provider_url == item.url and not item.service.draining

    assert alone.settle(item).settled_count == 2
    _confirm(alone, item)
    assert item.cli(*command) == 0
    out = capsys.readouterr().out
    assert "Unsettled jobs: 0" in out and "Uncollected in the payment contract: 0.00 USDC" not in out

    _chat(client, alone)
    first = _status(alone, item)["first_deadline"]
    _advance(alone, first - alone.w3.eth.get_block("latest")["timestamp"] - 1_700)
    item.service.verifier.invalidate_anchor_cache()  # type: ignore[attr-defined]
    assert item.cli(*command) == 1, "the job ends within 30 minutes"

    real = item.service.drain_status
    old = lambda: {k: v for k, v in real().items() if k not in ("lost_jobs", "lost_micro_usdc", "first_deadline")}  # noqa: E731
    monkeypatch.setattr(item.service, "drain_status", old)
    capsys.readouterr()
    assert item.cli(*command) == 0
    assert "Lost jobs: not reported" in capsys.readouterr().out


def test_drain_wait_names_the_missing_keeper_and_the_loss(
    alone: LocalMarket, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """TEST-013."""
    item = alone.provider()
    assert item.register() == 0
    charge = market_module._usdc(_chat(alone.buyer(), alone).charge_micro_usdc)
    monkeypatch.setattr(market_module, "DRAIN_POLL_SECONDS", 0.1)
    monkeypatch.setattr(market_module, "DRAIN_STALL_SECONDS", 0.0)
    real, asked = market_module._ask_machine, []

    def ask(*args: Any, **kwargs: Any) -> dict[str, Any]:
        asked.append(args[3])
        if len(asked) == 4:
            _expire(alone, item)
        return real(*args, **kwargs)

    monkeypatch.setattr(market_module, "_ask_machine", ask)
    command = ("drain", item.url, "--policy", str(alone.policy_file), "--wait")
    capsys.readouterr()
    assert item.cli(*command) == 1
    out = capsys.readouterr().out
    assert out.count("Is a keeper running? The first job is lost at ") == 1
    assert f"Lost jobs: 1 worth {charge}" in out and "safe to stop" in out
    assert item.cli(*command) == 0, "a loss from before does not count"
    assert "Lost jobs" not in capsys.readouterr().out

    changed = alone.provider(compose_edit=("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS"))
    for name in ("drain", "earnings"):
        assert changed.cli(name, changed.url, "--policy", str(alone.policy_file)) == 1
        assert "keep the version that this machine runs in your policy file" in capsys.readouterr().err


def test_one_keeper_token_can_be_revoked(
    alone: LocalMarket, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """TEST-040."""
    monkeypatch.setattr(market_simulator, "OUTBOX_TOKEN", "token-a,token-b")
    item = alone.provider()
    assert item.register() == 0
    _chat(alone.buyer(), alone)

    def reads(token: str) -> None:
        auth = f"Bearer {token}"
        job = _ask(alone, item, "GET", "/v1/outbox", auth=auth)["items"][0]
        body = {"channel": job["channel"], "job": job["job"]}
        assert _ask(alone, item, "POST", "/v1/outbox/ack", body=body, auth=auth)["requested"] == 1

    def refused(method: str, path: str, status: int, **options: Any) -> None:
        with pytest.raises(RuntimeError, match=f"HTTP {status}"):
            _ask(alone, item, method, path, **options)

    def revoke(token: str, meter: str | None = None, account: Any = None) -> dict[str, Any]:
        digest = hashlib.sha256(token.encode()).hexdigest()
        text = f"TIMP revoke {meter or item.service.signer.address} {digest}"
        signature = Web3.to_hex(Account.sign_message(encode_defunct(text=text), (account or item.account).key).signature)
        return {"token_sha256": digest, "signature": signature}

    path = "/v1/keeper-token/revoke"
    stranger = Account.create()
    reads("token-a")
    reads("token-b")
    refused("POST", path, 403, body={**revoke("token-a"), "signature": None}, auth="Bearer token-b")
    refused("POST", path, 403, body=revoke("token-a", meter=stranger.address))
    refused("POST", path, 403, body=revoke("token-a", account=stranger))
    refused("POST", path, 403, body={**revoke("token-a"), "signature": _signature(item)})
    refused("POST", path, 404, body=revoke("token-c"))
    reads("token-a")

    token_file = tmp_path / "token"
    token_file.write_text("token-a\n", "utf-8")
    command = ("revoke-token", item.url, "--policy", str(alone.policy_file), "--token-file", str(token_file))
    capsys.readouterr()
    assert item.cli(*command) == 0
    out = capsys.readouterr().out
    assert "Tokens that still work: 1" in out and "before the machine's next start" in out
    assert "Warning" not in out and "token-a" not in out

    for restarted in (False, True):
        if restarted:  # Only the process: the disk is the same.
            item.stop()
            item.start(keep_disk=True)
        for method, where in (("GET", "/v1/outbox"), ("POST", "/v1/outbox/ack"), ("GET", "/v1/drain")):
            refused(method, where, 403, auth="Bearer token-a")
        reads("token-b")

    token_file.write_text("token-b", "utf-8")
    assert item.cli(*command) == 0
    assert "Warning: no keeper can collect" in capsys.readouterr().out
    refused("GET", "/v1/outbox", 403, auth="Bearer token-b")
    token_file.write_text("token-a,token-b", "utf-8")
    assert item.cli(*command) == 1
    assert "cannot contain a comma" in capsys.readouterr().err


def test_an_ended_job_is_counted_as_lost_unless_it_was_paid(alone: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> None:
    """TEST-041."""
    item, client = alone.provider(), alone.buyer()
    assert item.register() == 0
    _chat(client, alone)
    with monkeypatch.context() as patch:  # The keeper pays, but the machine never hears of it.
        patch.setattr(item.service, "ack_outbox", lambda _: {"acknowledged": 0, "results": []})
        assert alone.settle(item).settled_count == 1
    charge = _chat(client, alone).charge_micro_usdc
    before = _status(alone, item)
    assert (before["unsettled_jobs"], before["lost_jobs"], before["lost_micro_usdc"]) == (2, 0, 0)
    assert before["first_deadline"] > alone.w3.eth.get_block("latest")["timestamp"]

    _ask(alone, item, "POST", "/v1/drain", body={"signature": _signature(item)})
    _expire(alone, item)
    with monkeypatch.context() as patch:

        def down(*_: Any) -> Any:
            raise OSError("no node")

        patch.setattr(item.service.verifier, "paid_jobs_at_anchor", down)
        status = _status(alone, item)
        assert (status["unsettled_jobs"], status["lost_jobs"], status["safe_to_stop"]) == (0, 0, False)
    for _ in range(2):
        status = _status(alone, item)
        assert (status["lost_jobs"], status["lost_micro_usdc"], status["first_deadline"]) == (1, charge, None)
        assert status["safe_to_stop"] is True
        item.stop()
        item.start(keep_disk=True)
        item.service.draining = True


# --- The shipped defaults fit together ------------------------------------------------------------


def test_first_request_waits_for_the_machines_confirmation_depth(alone: LocalMarket) -> None:
    """TEST-060."""
    item = alone.provider()
    assert item.register() == 0
    alone.w3.provider.make_request("anvil_mine", ["0x20"])
    item.service.verifier.confirmations = 15  # type: ignore[attr-defined]
    client = alone.buyer()
    object.__setattr__(client.config, "confirmations", 2)
    signed: list[Any] = []
    real = client.wallet.authorize_or_resume_job

    def authorize(*args: Any, **kwargs: Any) -> Any:
        signed.append(1)
        return real(*args, **kwargs)

    with mock.patch.object(client.wallet, "authorize_or_resume_job", authorize):
        assert _chat(client, alone).provider_url == item.url
    assert len(signed) == 1


def test_client_never_sends_a_job_that_the_shipped_machine_refuses_for_time(alone: LocalMarket) -> None:
    """TEST-073: the client's limit is 450 seconds, and this machine needs 300 and its model's 120."""
    item, client = alone.provider(), alone.buyer()
    assert item.register() == 0
    assert item.service.config.min_margin_seconds == 300
    channel = _chat(client, alone).channel_id_hex
    object.__setattr__(client.config, "budget_micro_usdc", client._committed_budget() + 1)
    deadline = alone.channel.functions.state(bytes.fromhex(channel[2:])).call()[0][3]
    real, offset = time.time, [0.0]

    def left(seconds: int) -> None:
        offset[0] = deadline - seconds - real()
        alone.w3.provider.make_request("evm_setNextBlockTimestamp", [deadline - seconds])
        alone.w3.provider.make_request("evm_mine", [])
        item.service.verifier.invalidate_anchor_cache()  # type: ignore[attr-defined]

    with mock.patch.object(time, "time", lambda: real() + offset[0]):
        left(475)
        assert _chat(client, alone).channel_id_hex == channel
        jobs = len(item.service.journal.get_outbox())
        left(440)
        with pytest.raises(Exception, match="budget"):
            _chat(client, alone)
        assert len(item.service.journal.get_outbox()) == jobs


# --- The keeper follows its providers --------------------------------------------------------------


def _keeper(market: LocalMarket, config: Path, **options: Any) -> KeeperService:
    w3 = Web3(Web3.HTTPProvider(market.rpc_url))
    keeper = KeeperService(
        w3, w3.eth.contract(address=market.channel.address, abi=market.channel_abi), sender=market.w3.eth.accounts[8],
        confirmations=1, providers_config_path=config, **options,
    )  # fmt: skip
    keeper.http_timeout = 5.0
    return keeper


def _by_policy(market: LocalMarket, *items: Provider, **changes: Any) -> str:
    entry = {"outbox_token": OUTBOX_TOKEN, "market_policy": str(market.policy_file)}
    return json.dumps({i.url: {**entry, "payee": i.account.address, **changes} for i in items})


def test_keeper_follows_a_machine_through_a_restart(alone: LocalMarket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keeper_module, "MARKET_CHECK_INTERVAL_SEC", 0.0)
    item, client = alone.provider(), alone.buyer()
    assert item.register() == 0
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, item))
    keeper = _keeper(alone, config)
    for _ in range(2):
        charge = _chat(client, alone, provider_url=item.url).charge_micro_usdc
        settled = 0
        for _ in range(40):
            settled += (report := keeper.settle_once()).total_amount
            if settled:
                break
            time.sleep(0.25)
        assert settled == charge, report
        item.stop()
        item.start()


def _by_measurements(item: Provider, **changes: Any) -> str:
    """The `keeper.json` of a machine that no market policy approves."""
    measurements = {r: item.machine.registers[r].hex() for r in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")}
    entry = {"outbox_token": OUTBOX_TOKEN, "payee": item.account.address, "measurements": measurements}
    return json.dumps({item.url: {**entry, **changes}})


@pytest.mark.parametrize("by", ["policy", "measurements"])
@pytest.mark.parametrize("running", [True, False], ids=["running keeper", "new keeper"])
def test_jobs_from_before_a_restart_with_new_keys_are_settled(
    alone: LocalMarket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, by: str, running: bool
) -> None:
    monkeypatch.setattr(keeper_module, "MARKET_CHECK_INTERVAL_SEC", 0.0)
    item, client = alone.provider(), alone.buyer()
    assert item.register() == 0
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, item) if by == "policy" else _by_measurements(item))
    keeper = _keeper(alone, config)
    if running:
        assert not keeper.settle_once().provider_errors
    charge = _chat(client, alone, provider_url=item.url).charge_micro_usdc
    old = item.service.signer.address, item.server.tls_pubkey_sha256
    item.stop()
    item.start(keep_disk=True)
    assert item.service.signer.address != old[0] and item.server.tls_pubkey_sha256 != old[1]
    for _ in range(40):
        if (report := keeper.settle_once()).total_amount:
            break
        time.sleep(0.25)
    assert report.total_amount == charge, report


def test_token_is_sent_only_to_a_machine_with_the_pinned_measurements(
    alone: LocalMarket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, fake = alone.provider(), alone.provider(genuine=False)
    tokens: list[str] = []
    real = provider_module._ProviderRequestHandler._require_outbox_auth
    monkeypatch.setattr(
        provider_module._ProviderRequestHandler, "_require_outbox_auth",
        lambda self: (tokens.append(self.headers["Authorization"]), real(self))[1],
    )  # fmt: skip
    monkeypatch.setattr(keeper_module.ssl, "create_default_context", keeper_module._build_pinned_ssl_context)
    config = tmp_path / "keeper.json"
    other = json.loads(_by_measurements(item))[item.url]["measurements"] | {"rtmr3": "11" * 48}
    for machine, text, reason in (
        (item, _by_measurements(item, measurements=other), "rtmr3"),
        (fake, _by_measurements(fake), "not signed by Intel"),
    ):
        config.write_text(text)
        assert reason in _keeper(alone, config).settle_once().provider_errors[machine.url]
    assert tokens == []

    checks: list[str] = []
    check = keeper_module._check_pinned_machine
    monkeypatch.setattr(keeper_module, "_check_pinned_machine", lambda *a: (checks.append(a[0]), check(*a))[1])
    config.write_text(_by_measurements(item))
    keeper = _keeper(alone, config)
    assert not keeper.settle_once().provider_errors
    seen = len(tokens)
    item.stop()
    item.start()
    for _ in range(5):
        assert "pin mismatch" in keeper.settle_once().provider_errors[item.url]
    assert len(tokens) == seen and checks == [item.url], "one check a minute"


def test_measurements_entry_is_refused_when_incomplete_or_mixed(alone: LocalMarket, tmp_path: Path) -> None:
    item = alone.provider()
    config = tmp_path / "keeper.json"
    good = json.loads(_by_measurements(item))[item.url]["measurements"]
    keeper_module._parse_providers_config(_by_measurements(item), config)
    for changes in (
        {"measurements": {k: v for k, v in good.items() if k != "rtmr2"}},
        {"measurements": good | {"rtmr2": ""}},
        {"measurements": good | {"rtmr2": []}},
        {"measurements": good | {"mrconfigid": "00" * 48}},
        {"measurements": "all"},
        {"payee": None},
        {"market_policy": str(alone.policy_file)},
        {"tls_spki_sha256": "11" * 32},
        {"allowed_identities": [[item.account.address, item.account.address]]},
    ):
        with pytest.raises(ValueError, match="measurements"):
            keeper_module._parse_providers_config(_by_measurements(item, **changes), config)


def test_keeper_command_needs_no_hand_edited_keys(
    alone: LocalMarket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    item = alone.provider()
    assert item.register() == 0
    _chat(alone.buyer(), alone)
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, item))
    account = Account.create()
    alone.fund(account.address)
    monkeypatch.setenv("TIMP_KEEPER_PRIVATE_KEY", account.key.hex())
    command = ["--rpc-url", alone.rpc_url, "--contract", alone.channel.address, "--providers-config", str(config),
               "--tx-state-path", str(tmp_path / "tx.json"), "--confirmations", "1", "--once"]  # fmt: skip
    capsys.readouterr()
    assert keeper_module.main(command) == 0
    assert json.loads(capsys.readouterr().out)["settled_count"] == 1
    config.write_text(_by_policy(alone, item, tls_spki_sha256="11" * 32))
    with pytest.raises(SystemExit):
        keeper_module.main(command)
    assert "remove them" in capsys.readouterr().err
    pins = {"tls_spki_sha256": "11" * 32, "allowed_identities": [[item.account.address, item.service.signer.address]]}
    by_hand, keeper = {item.url + "/": {"outbox_token": OUTBOX_TOKEN, **pins}}, _keeper(alone, config)
    with pytest.raises(ValueError, match="the same provider"):
        keeper.set_providers(
            keeper_module._parse_providers_config(json.dumps({**by_hand, **json.loads(_by_policy(alone, item))}), config)
        )


def test_token_is_sent_only_to_a_verified_machine(alone: LocalMarket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Another payee, changed software, or a restart that was not checked yet."""
    item, changed = alone.provider(), alone.provider(compose_edit=("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS"))
    tokens: list[str] = []
    real = provider_module._ProviderRequestHandler._require_outbox_auth
    monkeypatch.setattr(
        provider_module._ProviderRequestHandler, "_require_outbox_auth",
        lambda self: (tokens.append(self.headers["Authorization"]), real(self))[1],
    )  # fmt: skip
    # Even with a certificate that an ordinary client would accept.
    monkeypatch.setattr(keeper_module.ssl, "create_default_context", keeper_module._build_pinned_ssl_context)
    config = tmp_path / "keeper.json"
    for machine, payee, reason in (
        (item, changed.account.address, "the machine pays"),
        (changed, changed.account.address, "TIMP_LOG_PROMPTS"),
    ):
        config.write_text(_by_policy(alone, machine, payee=payee))
        report = _keeper(alone, config).settle_once()
        assert reason in report.provider_errors[machine.url]
    assert tokens == []

    checks: list[str] = []
    check = MarketPolicy.check_machine
    monkeypatch.setattr(MarketPolicy, "check_machine", lambda *args: (checks.append(args[1]), check(*args))[1])
    config.write_text(_by_policy(alone, item))
    keeper = _keeper(alone, config)
    assert not keeper.settle_once().provider_errors
    seen = len(tokens)
    item.stop()
    item.start()
    for _ in range(5):
        assert "pin mismatch" in keeper.settle_once().provider_errors[item.url]
    assert len(tokens) == seen and checks == [item.url], "one check a minute"


def test_changed_configuration_is_loaded_without_a_restart(alone: LocalMarket, tmp_path: Path) -> None:
    first, second = alone.provider(), alone.provider()
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, first))
    keeper = _keeper(alone, config)
    assert not keeper.settle_once().provider_errors and keeper.provider_urls == [first.url]
    pin, inflight = dict(keeper._origin_tls_pin_bytes), object()
    keeper._inflight_tx = inflight  # type: ignore[assignment]
    for broken in ("{", "[]", _by_policy(alone, first, payee="0x1"), _by_policy(alone, first, market_policy="none.json")):
        config.write_text(broken)
        assert not keeper.settle_once().provider_errors and keeper.provider_urls == [first.url]
    config.unlink()
    assert not keeper.settle_once().provider_errors and keeper.provider_urls == [first.url]

    by_hand = {
        "outbox_token": OUTBOX_TOKEN, "tls_spki_sha256": second.server.tls_pubkey_sha256.hex(),
        "allowed_identities": [[second.account.address, second.service.signer.address]],
    }  # fmt: skip
    config.write_text(json.dumps({**json.loads(_by_policy(alone, first)), second.url: by_hand}))
    assert not keeper.settle_once().provider_errors and keeper.provider_urls == [first.url, second.url]
    assert keeper._inflight_tx is inflight and pin.items() <= keeper._origin_tls_pin_bytes.items()
    config.write_text(json.dumps({second.url: by_hand}))
    assert not keeper.settle_once().provider_errors and keeper.provider_urls == [second.url]
    assert keeper._headers_for_url(first.url) == {}


def test_jobs_refused_under_old_settings_are_read_again(alone: LocalMarket, tmp_path: Path) -> None:
    item = alone.provider()
    assert item.register() == 0
    _chat(alone.buyer(), alone)
    config = tmp_path / "keeper.json"
    entry = {"outbox_token": OUTBOX_TOKEN, "tls_spki_sha256": item.server.tls_pubkey_sha256.hex()}
    for meter, settled in ((item.account.address, 0), (item.service.signer.address, 1)):
        config.write_text(json.dumps({item.url: {**entry, "allowed_identities": [[item.account.address, meter]]}}))
        keeper = keeper if settled else _keeper(alone, config)
        assert keeper.settle_once().settled_count == settled


def test_second_keeper_sends_nothing_for_a_paid_job(alone: LocalMarket, tmp_path: Path) -> None:
    item = alone.provider()
    assert item.register() == 0
    _chat(alone.buyer(), alone)
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, item))
    first, second = _keeper(alone, config), _keeper(alone, config)
    assert first.settle_once().settled_count == 1
    late = second.settle_once()
    assert late.tx_hashes == [] and late.settled_count == 0 and not late.errors


def test_verified_machine_is_paid_after_its_version_left_the_policy(alone: LocalMarket, tmp_path: Path) -> None:
    item = alone.provider()
    assert item.register() == 0
    policy, config = tmp_path / "policy.json", tmp_path / "keeper.json"
    policy.write_text(json.dumps(alone.policy_data))
    config.write_text(_by_policy(alone, item, market_policy="policy.json"))
    keeper = _keeper(alone, config)
    assert not keeper.settle_once().provider_errors
    policy.write_text("{")
    assert not keeper.settle_once().provider_errors, "an unreadable policy changes nothing"
    model = alone.policy_data["models"][alone.model]
    other = {**model, "compose": model["compose"].replace("TIMP_STRICT_SETTINGS", "TIMP_NEW_SETTING")}
    policy.write_text(json.dumps({**alone.policy_data, "models": {alone.model: other}}))
    charge = _chat(alone.buyer(), alone).charge_micro_usdc
    report = keeper.settle_once()
    assert report.total_amount == charge and not report.provider_errors
    assert "has not been verified" in _keeper(alone, config).settle_once().provider_errors[item.url]


def _outbox(jobs: list[tuple[Any, int]]) -> Any:
    """Serve jobs as (envelope, creation time) from a plain HTTP outbox, in the order of the provider."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            pass

        def do_GET(self) -> None:
            query = parse_qs(urlsplit(self.path).query)
            limit, cursor = int(query["limit"][0]), query.get("cursor", [""])[0]
            rows = sorted((f"{env.valid_until:020}:{env.receipt.job.hex()}", env, made) for env, made in jobs)
            page = [row for row in rows if row[0] > cursor][:limit]
            items = [{"cursor": key, "created_at": made, "envelope": envelope_to_dict(env)} for key, env, made in page]
            body = json.dumps({"items": items, "next_cursor": page[-1][0] if len(page) == limit else None}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_backlog_is_not_held_page_by_page() -> None:
    harness, now = _EconomicsHarness(), int(time.time())
    jobs = [(harness.make_envelope(charge_micro_usdc=100, expires_in_sec=3_600 + n), now - 1_000) for n in range(6)]
    server = _outbox(jobs)
    keeper = harness.make_keeper(
        config=KeeperConfig(max_gas_cost_wei=1), provider_urls=[f"http://127.0.0.1:{server.server_port}"],
        outbox_page_limit=2, allow_any_origin_identity=True,
    )  # fmt: skip
    assert keeper.settle_once().settled_count == 6
    server.shutdown()


def test_held_job_does_not_hide_a_newer_one_that_ends_sooner() -> None:
    harness, now = _EconomicsHarness(), int(time.time())
    paid, held, short = (harness.make_envelope(charge_micro_usdc=100, expires_in_sec=s) for s in (5_000, 6_000, 200))
    harness.paid_jobs.add((paid.channel, paid.receipt.job))
    jobs = [(paid, now), (held, now)]
    server = _outbox(jobs)
    keeper = harness.make_keeper(
        config=KeeperConfig(min_batch_size=3), provider_urls=[f"http://127.0.0.1:{server.server_port}"],
        allow_any_origin_identity=True,
    )  # fmt: skip
    assert keeper.settle_once().deferred_count == 1
    jobs.append((short, now))
    assert (short.channel, short.receipt.job) in {(d.channel, d.job) for d in keeper.settle_once().delivered}
    server.shutdown()
