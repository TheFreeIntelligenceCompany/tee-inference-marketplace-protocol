"""E2E tests for DX integration of Streaming SSE (#5) and Provider Registry & Failover (#6).

Covers:
1. `from timp import OpenAI` with `stream=True` yielding `ChatCompletionChunk` objects.
2. `TimpClient` discovering a provider via `ProviderRegistry` by model name, enforcing
   allowlisted `expected_mrtd` / `expected_rtmr3` / `expected_tls_pubkey_sha256` /
   `expected_meter_address`, and rejecting mismatched measurements.
3. Automatic failover from a 500-failing or dead primary registry provider to a healthy
   secondary provider for both `TimpClient.chat()` and `TimpClient.chat_stream()`.
4. `AutoPilotProxyServer` (`timp up`) transparent SSE streaming for `stream: true`.
5. CLI (`--registry`, `--registry-signer`, `timp chat --stream`, `timp models`) and
   MCP `config_from_env()` registry configuration.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import secrets
import socket
import tempfile
import threading
import time
from typing import Any
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from eth_account import Account
from nacl.public import PrivateKey as X25519PrivateKey

from timp import (
    ChatCompletion,
    ChatCompletionChunk,
    OpenAI,
    ProviderEntry,
    ProviderRegistry,
    TimpClient,
    TimpConfig,
)
from timp.cli import (
    AutoPilotProxyServer,
    _cmd_chat,
    _cmd_models,
    build_config_from_args,
    build_parser,
)
from timp.enclave import LocalDevSigner
from timp.mcp_server import config_from_env
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    DeterministicDevBackend,
    ProviderConfig,
    ProviderServer,
    ProviderService,
    StaticChannelVerifier,
)
from timp.registry import RegistryManifest, sign_manifest
from timp.wire import (
    ChannelTerms,
    address_from_privkey,
    channel_id as compute_channel_id,
)

CHAIN_ID = 31337
CONTRACT_ADDR = "0x3333333333333333333333333333333333333333"
TOKEN_ADDR = "0x4444444444444444444444444444444444444444"
MODEL_ID = "timp-dx-stream-reg-v1"
RATES: tuple[int, int, int, int] = (3_000_000, 1_000_000, 2_000_000, 4_000_000)


# ---------------------------------------------------------------------------
# Lightweight Local Test Harness (FakeWeb3 + Real ProviderServer)
# ---------------------------------------------------------------------------


class _FakeCall:
    def __init__(self, value: Any) -> None:
        self._value = value

    def call(self, *args: Any, **kwargs: Any) -> Any:
        return self._value


class _FakeFunctions:
    def __init__(self, *, usdc_balance: int = 10_000_000) -> None:
        self._usdc_balance = usdc_balance

    def token(self) -> _FakeCall:
        return _FakeCall(TOKEN_ADDR)

    def balanceOf(self, _addr: str) -> _FakeCall:
        return _FakeCall(self._usdc_balance)

    def paidJob(self, _ch: bytes, _job: bytes) -> _FakeCall:
        return _FakeCall(False)

    def credit(self, _addr: str) -> _FakeCall:
        return _FakeCall(0)


class _FakeContract:
    def __init__(self, *, usdc_balance: int = 10_000_000) -> None:
        self.functions = _FakeFunctions(usdc_balance=usdc_balance)


class _FakeEth:
    def __init__(self, chain_id: int = CHAIN_ID, usdc_balance: int = 10_000_000) -> None:
        self.chain_id = chain_id
        self._usdc_balance = usdc_balance

    def contract(self, address: str, abi: Any) -> _FakeContract:
        return _FakeContract(usdc_balance=self._usdc_balance)

    def get_balance(self, _addr: str) -> int:
        return 10**18

    def get_block(self, _block_id: Any) -> dict[str, Any]:
        return {"number": 100, "timestamp": int(time.time())}


class _FakeWeb3:
    def __init__(self, chain_id: int = CHAIN_ID, usdc_balance: int = 10_000_000) -> None:
        self.eth = _FakeEth(chain_id=chain_id, usdc_balance=usdc_balance)


class _MeasuredDevSigner(LocalDevSigner):
    """LocalDevSigner that attaches deterministic MRTD and RTMR3 fields to its report."""

    def __init__(
        self,
        private_key: SigningKey | bytes | None = None,
        *,
        model_id: str = MODEL_ID,
        mrtd: str,
        rtmr3: str,
    ) -> None:
        super().__init__(private_key, model_id=model_id)
        self.mrtd = mrtd
        self.rtmr3 = rtmr3

    def attestation_report(
        self,
        nonce: bytes,
        *,
        tls_pubkey_sha256: bytes | None = None,
    ) -> dict[str, Any]:
        report = super().attestation_report(nonce, tls_pubkey_sha256=tls_pubkey_sha256)
        report["mrtd"] = self.mrtd
        report["rtmr3"] = self.rtmr3
        return report


def _bind_auto_open(
    client: TimpClient,
    verifiers_by_url: dict[str, StaticChannelVerifier],
) -> None:
    """Patch `client.wallet.open_channel` so auto-opened channels register with `StaticChannelVerifier`."""

    def _fake_open_channel(
        _w3: Any,
        contract_addr: str,
        provider_url: str,
        provider_addr: str,
        meter_addr: str,
        rates: tuple[int, int, int, int],
        deposit: int,
        deadline: int,
        *,
        model: str = "",
        **_kwargs: Any,
    ) -> bytes:
        salt = secrets.token_bytes(32)
        terms = ChannelTerms(
            provider=provider_addr,
            meter=meter_addr,
            reader=client.wallet.reader_public_key,
            deadline=deadline,
            rates=rates,
        )
        ch_id = compute_channel_id(
            client.chain_id,
            contract_addr,
            client.buyer_address,
            salt,
            terms,
            deposit,
        )
        client.wallet.register_channel(
            chain_id=client.chain_id,
            contract=contract_addr,
            channel_id=ch_id,
            provider_url=provider_url,
            provider_addr=provider_addr,
            meter_addr=meter_addr,
            rates=rates,
            deposit=deposit,
            deadline=deadline,
            model=model,
            salt=salt,
        )
        verifier = verifiers_by_url.get(provider_url.rstrip("/"))
        if verifier is not None:
            verifier.register(
                ChannelState(
                    channel=ch_id,
                    buyer=client.buyer_address,
                    terms=terms,
                    deposited=deposit,
                    spent=0,
                    closed=False,
                    paid_job=False,
                    chain_timestamp=int(time.time()),
                )
            )
        return ch_id

    client.wallet.open_channel = _fake_open_channel  # type: ignore[method-assign]


@contextmanager
def _start_provider(
    workdir: Path,
    name: str,
    *,
    model_id: str = MODEL_ID,
    tls_enabled: bool = False,
    mrtd: str | None = None,
    rtmr3: str | None = None,
) -> Iterator[dict[str, Any]]:
    provider_sk = SigningKey()
    provider_addr = address_from_privkey(provider_sk)
    meter_sk = SigningKey()
    if mrtd is not None and rtmr3 is not None:
        signer: LocalDevSigner = _MeasuredDevSigner(
            meter_sk.secret,
            model_id=model_id,
            mrtd=mrtd,
            rtmr3=rtmr3,
        )
    else:
        signer = LocalDevSigner(meter_sk.secret, model_id=model_id)

    journal = AdmissionJournal(workdir / f"{name}.db")
    verifier = StaticChannelVerifier()
    service = ProviderService(
        ProviderConfig(
            provider_address=provider_addr,
            chain_id=CHAIN_ID,
            contract_address=CONTRACT_ADDR,
            model_id=model_id,
            rates=RATES,
            min_margin_seconds=30,
            outbox_bearer_token=f"outbox-{name}",
        ),
        signer=signer,
        journal=journal,
        backend=DeterministicDevBackend(model_id=model_id),
        verifier=verifier,
    )
    if tls_enabled:
        server = ProviderServer(
            ("127.0.0.1", 0),
            service,
            tls_enabled=True,
            tls_cert_path=workdir / f"{name}-cert.pem",
            tls_key_path=workdir / f"{name}-key.pem",
        )
    else:
        server = ProviderServer(("127.0.0.1", 0), service, tls_enabled=False)

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "provider_addr": provider_addr,
            "meter_addr": signer.address,
            "signer": signer,
            "verifier": verifier,
            "server": server,
            "base_url": server.base_url,
            "tls_spki_hex": (
                "0x" + server.tls_pubkey_sha256.hex()
                if server.tls_pubkey_sha256 is not None
                else None
            ),
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
        journal.close()


@contextmanager
def _start_failing_500_provider(
    *,
    provider_addr: str,
    meter_addr: str,
    model_id: str = MODEL_ID,
    fail_on_quote: bool = False,
) -> Iterator[dict[str, Any]]:
    """HTTP server returning 500 on `/v1/infer` (or `/v1/quote`) to test failover."""
    hits: dict[str, int] = {"quote": 0, "infer": 0}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/v1/quote":
                hits["quote"] += 1
                if fail_on_quote:
                    body = b'{"error":"internal_error"}'
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                payload = json.dumps(
                    {
                        "chain_id": CHAIN_ID,
                        "contract": CONTRACT_ADDR,
                        "provider": provider_addr,
                        "meter": meter_addr,
                        "model_id": model_id,
                        "rates": list(RATES),
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            hits["infer"] += 1
            body = b'{"error":"backend_unavailable"}'
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield {"base_url": f"http://{host}:{port}", "hits": hits}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _unused_local_url() -> str:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}"


def _parse_sse_body(raw_body: str) -> tuple[list[dict[str, Any]], bool]:
    chunks: list[dict[str, Any]] = []
    saw_done = False
    for line in raw_body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(":"):
            continue
        if not stripped.startswith("data:"):
            continue
        payload = stripped[5:].strip()
        if payload == "[DONE]":
            saw_done = True
            break
        chunks.append(json.loads(payload))
    return chunks, saw_done


# ---------------------------------------------------------------------------
# Test Suite
# ---------------------------------------------------------------------------


class TestDXStreamingAndRegistry(unittest.TestCase):
    def test_public_exports(self) -> None:
        import timp

        self.assertIs(timp.ProviderRegistry, ProviderRegistry)
        self.assertIs(timp.ProviderEntry, ProviderEntry)
        self.assertIs(timp.OpenAI, OpenAI)
        self.assertIs(timp.ChatCompletionChunk, ChatCompletionChunk)

    def test_openai_sdk_streaming_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            workdir = Path(td)
            buyer_sk = SigningKey()
            with _start_provider(workdir, "stream_provider", tls_enabled=False) as prov:
                cfg = TimpConfig(
                    rpc_url="http://127.0.0.1:8545",
                    contract_address=CONTRACT_ADDR,
                    provider_urls=(prov["base_url"],),
                    private_key="0x" + buyer_sk.secret.hex(),
                    db_path=workdir / "wallet.db",
                    reader_private_key=bytes(X25519PrivateKey.generate()),
                    allow_insecure_http=True,
                    allow_unverified_dev_attestation=True,
                    auto_recover_timeout_sec=0.0,
                )
                with TimpClient(cfg, w3=_FakeWeb3()) as client:  # type: ignore[arg-type]
                    _bind_auto_open(client, {prov["base_url"]: prov["verifier"]})
                    sdk = OpenAI(client=client)

                    # Streaming path: returns Iterator[ChatCompletionChunk]
                    stream_iter = sdk.chat.completions.create(
                        model=MODEL_ID,
                        messages=[{"role": "user", "content": "Stream via OpenAI SDK"}],
                        max_tokens=32,
                        temperature=0.0,
                        stream=True,
                    )
                    chunks = list(stream_iter)
                    self.assertGreaterEqual(len(chunks), 3)
                    self.assertTrue(all(isinstance(c, ChatCompletionChunk) for c in chunks))

                    deltas = [
                        c.choices[0].delta.content
                        for c in chunks
                        if c.choices and c.choices[0].delta.content
                    ]
                    self.assertGreater(len(deltas), 1)
                    assembled = "".join(deltas)
                    self.assertIn("Deterministic response for:", assembled)

                    first_dump = chunks[0].model_dump()
                    self.assertEqual(first_dump["object"], "chat.completion.chunk")
                    self.assertIn("choices", first_dump)

                    final_chunk = chunks[-1]
                    self.assertEqual(final_chunk.choices[0].finish_reason, "stop")
                    self.assertIsNotNone(final_chunk.usage)
                    self.assertIsNotNone(final_chunk.timp)
                    assert final_chunk.timp is not None
                    self.assertGreater(int(final_chunk.timp["actual_charge"]), 0)

                    # Non-streaming path still returns ChatCompletion directly.
                    non_stream = sdk.chat.completions.create(
                        model=MODEL_ID,
                        messages=[{"role": "user", "content": "Non-streaming check"}],
                        max_tokens=16,
                        temperature=0.0,
                        stream=False,
                    )
                    self.assertIsInstance(non_stream, ChatCompletion)
                    self.assertIn("Deterministic response for:", non_stream.choices[0].message.content)

    def test_registry_discovery_and_measurement_allowlist_enforcement(self) -> None:
        good_mrtd = "0x" + ("ab" * 48)
        good_rtmr3 = "0x" + ("cd" * 48)
        wrong_mrtd = "0x" + ("ef" * 48)

        with tempfile.TemporaryDirectory() as td:
            workdir = Path(td)
            buyer_sk = SigningKey()
            manifest_signer = Account.create()

            with _start_provider(
                workdir,
                "attested_tls",
                tls_enabled=True,
                mrtd=good_mrtd,
                rtmr3=good_rtmr3,
            ) as prov:
                assert prov["tls_spki_hex"] is not None
                entry = ProviderEntry(
                    provider_id="attested-1",
                    url=prov["base_url"],
                    models=[MODEL_ID],
                    chain_id=CHAIN_ID,
                    contract_address=CONTRACT_ADDR,
                    expected_mrtd=good_mrtd,
                    expected_rtmr3=good_rtmr3,
                    expected_tls_pubkey_sha256=prov["tls_spki_hex"],
                    expected_meter_address=prov["meter_addr"],
                    price_per_1m_input_micro_usdc=RATES[0],
                    price_per_1m_output_micro_usdc=RATES[2],
                    priority=10,
                )
                signed = sign_manifest(
                    RegistryManifest(providers=[entry]).to_dict(include_signature=False),
                    manifest_signer.key,
                )
                manifest_path = workdir / "registry.json"
                manifest_path.write_text(json.dumps(signed), encoding="utf-8")

                # 1. Matching allowlist succeeds for both chat() and chat_stream().
                cfg = TimpConfig(
                    rpc_url="http://127.0.0.1:8545",
                    contract_address=CONTRACT_ADDR,
                    provider_urls=(),
                    private_key="0x" + buyer_sk.secret.hex(),
                    db_path=workdir / "wallet_ok.db",
                    reader_private_key=bytes(X25519PrivateKey.generate()),
                    allow_unverified_dev_attestation=True,
                    auto_recover_timeout_sec=0.0,
                    registry_path=str(manifest_path),
                    registry_signer=manifest_signer.address,
                )
                with TimpClient(cfg, w3=_FakeWeb3()) as client:  # type: ignore[arg-type]
                    _bind_auto_open(client, {prov["base_url"]: prov["verifier"]})
                    res = client.chat(
                        MODEL_ID,
                        [{"role": "user", "content": "Registry allowlist verified"}],
                        max_tokens=24,
                    )
                    self.assertEqual(res.provider_url, prov["base_url"])
                    self.assertIn("Deterministic response for:", res.content)

                    chunks = list(
                        client.chat_stream(
                            MODEL_ID,
                            [{"role": "user", "content": "Registry allowlist stream"}],
                            max_tokens=24,
                        )
                    )
                    self.assertGreaterEqual(len(chunks), 3)
                    self.assertIn("timp", chunks[-1])

                # 2. Mismatched MRTD in allowlist MUST be rejected with ValueError.
                bad_mrtd_entry = ProviderEntry(
                    provider_id="attested-bad-mrtd",
                    url=prov["base_url"],
                    models=[MODEL_ID],
                    chain_id=CHAIN_ID,
                    contract_address=CONTRACT_ADDR,
                    expected_mrtd=wrong_mrtd,
                    expected_rtmr3=good_rtmr3,
                    expected_tls_pubkey_sha256=prov["tls_spki_hex"],
                    expected_meter_address=prov["meter_addr"],
                )
                bad_cfg = TimpConfig(
                    rpc_url="http://127.0.0.1:8545",
                    contract_address=CONTRACT_ADDR,
                    provider_urls=(),
                    private_key="0x" + buyer_sk.secret.hex(),
                    db_path=workdir / "wallet_bad_mrtd.db",
                    reader_private_key=bytes(X25519PrivateKey.generate()),
                    allow_unverified_dev_attestation=True,
                    auto_recover_timeout_sec=0.0,
                    registry=ProviderRegistry.from_entries([bad_mrtd_entry]),
                )
                with TimpClient(bad_cfg, w3=_FakeWeb3()) as bad_client:  # type: ignore[arg-type]
                    _bind_auto_open(bad_client, {prov["base_url"]: prov["verifier"]})
                    with self.assertRaisesRegex(ValueError, "mrtd mismatch"):
                        bad_client.chat(
                            MODEL_ID,
                            [{"role": "user", "content": "Should fail allowlist"}],
                            max_tokens=16,
                        )

    def test_registry_automatic_failover_from_500_and_dead_primary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            workdir = Path(td)
            buyer_sk = SigningKey()

            with (
                _start_provider(workdir, "secondary", tls_enabled=False) as secondary,
                _start_failing_500_provider(
                    provider_addr=secondary["provider_addr"],
                    meter_addr=secondary["meter_addr"],
                    fail_on_quote=False,
                ) as primary_500,
            ):
                # Case A: Primary returns 500 on /v1/infer -> TimpClient.chat() fails over to secondary.
                registry_500 = ProviderRegistry.from_entries(
                    [
                        ProviderEntry(
                            provider_id="primary-500",
                            url=primary_500["base_url"],
                            models=[MODEL_ID],
                            chain_id=CHAIN_ID,
                            contract_address=CONTRACT_ADDR,
                            priority=10,
                        ),
                        ProviderEntry(
                            provider_id="secondary-ok",
                            url=secondary["base_url"],
                            models=[MODEL_ID],
                            chain_id=CHAIN_ID,
                            contract_address=CONTRACT_ADDR,
                            priority=20,
                        ),
                    ]
                )
                cfg = TimpConfig(
                    rpc_url="http://127.0.0.1:8545",
                    contract_address=CONTRACT_ADDR,
                    provider_urls=(),
                    private_key="0x" + buyer_sk.secret.hex(),
                    db_path=workdir / "wallet_failover_500.db",
                    reader_private_key=bytes(X25519PrivateKey.generate()),
                    allow_insecure_http=True,
                    allow_unverified_dev_attestation=True,
                    auto_recover_timeout_sec=0.0,
                    registry=registry_500,
                )
                with TimpClient(cfg, w3=_FakeWeb3()) as client:  # type: ignore[arg-type]
                    _bind_auto_open(client, {secondary["base_url"]: secondary["verifier"]})
                    result = client.chat(
                        MODEL_ID,
                        [{"role": "user", "content": "Failover from 500 primary"}],
                        max_tokens=24,
                    )
                    self.assertEqual(result.provider_url, secondary["base_url"])
                    self.assertIn("Deterministic response for:", result.content)
                    self.assertGreaterEqual(primary_500["hits"]["infer"], 1)
                    self.assertFalse(registry_500.is_healthy(primary_500["base_url"]))
                    self.assertTrue(registry_500.is_healthy(secondary["base_url"]))

                # Case B: Dead primary (connection refused) -> TimpClient.chat_stream() fails over to secondary.
                dead_url = _unused_local_url()
                registry_dead = ProviderRegistry.from_entries(
                    [
                        ProviderEntry(
                            provider_id="primary-dead",
                            url=dead_url,
                            models=[MODEL_ID],
                            chain_id=CHAIN_ID,
                            contract_address=CONTRACT_ADDR,
                            priority=10,
                        ),
                        ProviderEntry(
                            provider_id="secondary-ok",
                            url=secondary["base_url"],
                            models=[MODEL_ID],
                            chain_id=CHAIN_ID,
                            contract_address=CONTRACT_ADDR,
                            priority=20,
                        ),
                    ]
                )
                cfg_stream = TimpConfig(
                    rpc_url="http://127.0.0.1:8545",
                    contract_address=CONTRACT_ADDR,
                    provider_urls=(),
                    private_key="0x" + buyer_sk.secret.hex(),
                    db_path=workdir / "wallet_failover_stream.db",
                    reader_private_key=bytes(X25519PrivateKey.generate()),
                    allow_insecure_http=True,
                    allow_unverified_dev_attestation=True,
                    auto_recover_timeout_sec=0.0,
                    registry=registry_dead,
                )
                with TimpClient(cfg_stream, w3=_FakeWeb3()) as stream_client:  # type: ignore[arg-type]
                    _bind_auto_open(stream_client, {secondary["base_url"]: secondary["verifier"]})
                    chunks = list(
                        stream_client.chat_stream(
                            MODEL_ID,
                            [{"role": "user", "content": "Streaming failover from dead primary"}],
                            max_tokens=24,
                        )
                    )
                    self.assertGreaterEqual(len(chunks), 3)
                    self.assertFalse(registry_dead.is_healthy(dead_url))
                    self.assertTrue(registry_dead.is_healthy(secondary["base_url"]))
                    self.assertIn("timp", chunks[-1])

    def test_autopilot_proxy_transparent_sse_streaming(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            workdir = Path(td)
            buyer_sk = SigningKey()
            with _start_provider(workdir, "proxy_prov", tls_enabled=False) as prov:
                cfg = TimpConfig(
                    rpc_url="http://127.0.0.1:8545",
                    contract_address=CONTRACT_ADDR,
                    provider_urls=(prov["base_url"],),
                    private_key="0x" + buyer_sk.secret.hex(),
                    db_path=workdir / "wallet_proxy.db",
                    reader_private_key=bytes(X25519PrivateKey.generate()),
                    allow_insecure_http=True,
                    allow_unverified_dev_attestation=True,
                    auto_recover_timeout_sec=0.0,
                )
                with TimpClient(cfg, w3=_FakeWeb3()) as client:  # type: ignore[arg-type]
                    _bind_auto_open(client, {prov["base_url"]: prov["verifier"]})
                    token = "timp-test-proxy-token"
                    proxy = AutoPilotProxyServer(("127.0.0.1", 0), client, api_key=token)
                    proxy.start_background()
                    try:
                        req = Request(
                            f"{proxy.base_url}/v1/chat/completions",
                            data=json.dumps(
                                {
                                    "model": MODEL_ID,
                                    "messages": [{"role": "user", "content": "Proxy SSE test"}],
                                    "max_tokens": 32,
                                    "temperature": 0.0,
                                    "stream": True,
                                }
                            ).encode("utf-8"),
                            headers={
                                "Content-Type": "application/json",
                                "Authorization": f"Bearer {token}",
                            },
                            method="POST",
                        )
                        with urlopen(req, timeout=15) as resp:
                            self.assertEqual(resp.status, 200)
                            self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
                            body = resp.read().decode("utf-8")

                        chunks, saw_done = _parse_sse_body(body)
                        self.assertTrue(saw_done)
                        self.assertGreaterEqual(len(chunks), 3)
                        assembled = "".join(
                            c["choices"][0]["delta"].get("content", "")
                            for c in chunks
                            if c.get("choices") and c["choices"][0].get("delta")
                        )
                        self.assertIn("Deterministic response for:", assembled)
                        self.assertIn("timp", chunks[-1])
                    finally:
                        proxy.stop()

    def test_cli_flags_models_and_chat_stream_and_mcp_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            workdir = Path(td)
            buyer_sk = SigningKey()
            key_file = workdir / "buyer.key"
            key_file.write_text("0x" + buyer_sk.secret.hex() + "\n", encoding="utf-8")
            os.chmod(key_file, 0o600)

            manifest_signer = Account.create()
            with _start_provider(workdir, "cli_prov", tls_enabled=False) as prov:
                entry = ProviderEntry(
                    provider_id="cli-prov-1",
                    url=prov["base_url"],
                    models=[MODEL_ID, "registry-extra-model"],
                    chain_id=CHAIN_ID,
                    contract_address=CONTRACT_ADDR,
                    price_per_1m_input_micro_usdc=RATES[0],
                    price_per_1m_output_micro_usdc=RATES[2],
                )
                signed = sign_manifest(
                    RegistryManifest(providers=[entry]).to_dict(include_signature=False),
                    manifest_signer.key,
                )
                manifest_path = workdir / "cli_registry.json"
                manifest_path.write_text(json.dumps(signed), encoding="utf-8")

                # 1. CLI arg parsing + config_from_args with --registry and --registry-signer
                parser = build_parser()
                parsed_args = parser.parse_args(
                    [
                        "chat",
                        "Stream from CLI",
                        "--model",
                        MODEL_ID,
                        "--stream",
                        "--rpc-url",
                        "http://127.0.0.1:8545",
                        "--contract",
                        CONTRACT_ADDR,
                        "--private-key-file",
                        str(key_file),
                        "--db",
                        str(workdir / "cli_wallet.db"),
                        "--registry",
                        str(manifest_path),
                        "--registry-signer",
                        manifest_signer.address,
                        "--allow-insecure-http",
                        "--allow-unverified-dev-attestation",
                    ]
                )
                cfg = build_config_from_args(parsed_args)
                self.assertEqual(cfg.registry_path, str(manifest_path))
                self.assertEqual(cfg.registry_signer, manifest_signer.address)

                # 2. timp models + timp chat --stream via TimpClient
                with TimpClient(cfg, w3=_FakeWeb3()) as client:  # type: ignore[arg-type]
                    _bind_auto_open(client, {prov["base_url"]: prov["verifier"]})

                    models_args = parser.parse_args(["models", "--json"])
                    models_buf = io.StringIO()
                    with redirect_stdout(models_buf):
                        rc = _cmd_models(client, models_args)
                    self.assertEqual(rc, 0)
                    listed = json.loads(models_buf.getvalue())
                    listed_ids = {m["id"] for m in listed}
                    self.assertIn(MODEL_ID, listed_ids)
                    self.assertIn("registry-extra-model", listed_ids)

                    chat_buf = io.StringIO()
                    with redirect_stdout(chat_buf):
                        rc_chat = _cmd_chat(client, parsed_args)
                    self.assertEqual(rc_chat, 0)
                    self.assertIn("Deterministic response for:", chat_buf.getvalue())

                # 3. MCP config_from_env works with TIMP_REGISTRY_PATH and without TIMP_PROVIDERS
                mcp_cfg = config_from_env(
                    {
                        "TIMP_RPC_URL": "http://127.0.0.1:8545",
                        "TIMP_CONTRACT_ADDRESS": CONTRACT_ADDR,
                        "TIMP_BUYER_PRIVATE_KEY": "0x" + buyer_sk.secret.hex(),
                        "TIMP_REGISTRY_PATH": str(manifest_path),
                        "TIMP_REGISTRY_SIGNER": manifest_signer.address,
                    }
                )
                self.assertEqual(mcp_cfg.registry_path, str(manifest_path))
                self.assertEqual(mcp_cfg.registry_signer, manifest_signer.address)
                self.assertEqual(mcp_cfg.provider_urls, ())

    def test_registry_allowlist_does_not_bypass_missing_dcap_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            workdir = Path(td)
            buyer_sk = SigningKey()
            entry = ProviderEntry(
                provider_id="https-pinned",
                url="https://enclave.example.com:8788",
                models=[MODEL_ID],
                chain_id=CHAIN_ID,
                contract_address=CONTRACT_ADDR,
                expected_mrtd="0x" + ("aa" * 48),
                expected_rtmr3="0x" + ("bb" * 48),
            )
            cfg = TimpConfig(
                rpc_url="http://127.0.0.1:8545",
                contract_address=CONTRACT_ADDR,
                provider_urls=(),
                private_key="0x" + buyer_sk.secret.hex(),
                db_path=str(workdir / "buyer.db"),
                registry=ProviderRegistry.from_entries([entry]),
                allow_unverified_dev_attestation=False,
                attestation_verifier=None,
            )
            with TimpClient(cfg, w3=_FakeWeb3()) as client:  # type: ignore[arg-type]
                self.assertIsNone(client._attestation_verifier_for_entry(entry))
                with self.assertRaisesRegex(ValueError, "attestation_verifier is required"):
                    client._verify_entry_allowlist(entry)

    def test_autopilot_proxy_proof_endpoint(self) -> None:
        good_mrtd = "0x" + ("11" * 48)
        good_rtmr3 = "0x" + ("22" * 48)
        secret_prompt_marker = "TOP-SECRET-PROMPT-NEVER-LEAK"
        secret_rpc_key = "super-secret-rpc-api-key-999"

        with tempfile.TemporaryDirectory() as td:
            workdir = Path(td)
            buyer_sk = SigningKey()
            buyer_priv_hex = "0x" + buyer_sk.secret.hex()

            with _start_provider(
                workdir,
                "proof_tls_prov",
                tls_enabled=True,
                mrtd=good_mrtd,
                rtmr3=good_rtmr3,
            ) as prov:
                assert prov["tls_spki_hex"] is not None
                entry = ProviderEntry(
                    provider_id="proof-enclave-1",
                    url=prov["base_url"],
                    models=[MODEL_ID],
                    chain_id=CHAIN_ID,
                    contract_address=CONTRACT_ADDR,
                    expected_mrtd=good_mrtd,
                    expected_rtmr3=good_rtmr3,
                    expected_tls_pubkey_sha256=prov["tls_spki_hex"],
                    expected_meter_address=prov["meter_addr"],
                    region="us-east-1",
                    gpu_model="NVIDIA H100 80GB",
                )
                cfg = TimpConfig(
                    rpc_url=f"https://rpc.example.com/{secret_rpc_key}",
                    contract_address=CONTRACT_ADDR,
                    provider_urls=(),
                    private_key=buyer_priv_hex,
                    db_path=workdir / "wallet_proof.db",
                    reader_private_key=bytes(X25519PrivateKey.generate()),
                    allow_unverified_dev_attestation=True,
                    auto_recover_timeout_sec=0.0,
                    registry=ProviderRegistry.from_entries([entry]),
                )
                with TimpClient(cfg, w3=_FakeWeb3()) as client:  # type: ignore[arg-type]
                    _bind_auto_open(client, {prov["base_url"]: prov["verifier"]})
                    token = "timp-proof-secret-bearer-token"
                    proxy = AutoPilotProxyServer(("127.0.0.1", 0), client, api_key=token)
                    proxy.start_background()
                    try:
                        # 1. Missing bearer auth -> 401
                        with self.assertRaises(HTTPError) as exc_ctx:
                            urlopen(f"{proxy.base_url}/timp/proof", timeout=10)
                        self.assertEqual(exc_ctx.exception.code, 401)

                        # 2. Authenticated GET /timp/proof before inference
                        def _get_proof() -> dict[str, Any]:
                            req = Request(
                                f"{proxy.base_url}/timp/proof",
                                headers={"Authorization": f"Bearer {token}"},
                                method="GET",
                            )
                            with urlopen(req, timeout=10) as resp:
                                self.assertEqual(resp.status, 200)
                                raw = resp.read().decode("utf-8")
                            # Secret-free guarantee
                            self.assertNotIn(buyer_priv_hex, raw)
                            self.assertNotIn(buyer_sk.secret.hex(), raw)
                            self.assertNotIn(secret_rpc_key, raw)
                            self.assertNotIn(token, raw)
                            self.assertNotIn(secret_prompt_marker, raw)
                            self.assertNotIn("Deterministic response for:", raw)
                            return json.loads(raw)

                        initial = _get_proof()
                        self.assertEqual(initial["buyer_address"], client.buyer_address)
                        self.assertEqual(initial["chain_id"], CHAIN_ID)
                        self.assertEqual(initial["contract_address"], CONTRACT_ADDR)
                        self.assertEqual(initial["budget_micro_usdc"], cfg.budget_micro_usdc)
                        self.assertEqual(initial["spent_micro_usdc"], 0)
                        self.assertEqual(initial["channels"], [])
                        self.assertIsNone(initial["last_receipt"])
                        self.assertEqual(len(initial["pinned_providers"]), 1)
                        self.assertEqual(initial["pinned_providers"][0]["expected_mrtd"], good_mrtd)
                        self.assertEqual(initial["pinned_providers"][0]["expected_rtmr3"], good_rtmr3)

                        # 3. Non-streaming chat() populates channel, TLS pin, and last_receipt
                        chat_res = client.chat(
                            MODEL_ID,
                            [{"role": "user", "content": secret_prompt_marker}],
                            max_tokens=24,
                        )
                        after_chat = _get_proof()
                        self.assertEqual(len(after_chat["channels"]), 1)
                        ch = after_chat["channels"][0]
                        self.assertEqual(ch["channel_id"], chat_res.channel_id_hex)
                        self.assertEqual(ch["provider"], prov["provider_addr"])
                        self.assertEqual(ch["meter"], prov["meter_addr"])
                        self.assertGreater(ch["deposit_micro_usdc"], 0)
                        self.assertGreater(ch["spent_micro_usdc"], 0)
                        self.assertEqual(
                            ch["deposit_micro_usdc"],
                            ch["spent_micro_usdc"] + ch["remaining_micro_usdc"],
                        )
                        self.assertIn("deadline", ch)
                        self.assertIn("opened_block", ch)

                        self.assertEqual(len(after_chat["pinned_providers"]), 1)
                        pin = after_chat["pinned_providers"][0]
                        self.assertEqual(pin["url"], prov["base_url"])
                        self.assertEqual(pin["tls_pubkey_sha256"], prov["tls_spki_hex"])
                        self.assertEqual(pin["trust_level"], "dev_unverified")
                        self.assertEqual(pin["provider_id"], "proof-enclave-1")
                        self.assertEqual(pin["expected_mrtd"], good_mrtd)
                        self.assertEqual(pin["expected_rtmr3"], good_rtmr3)
                        self.assertEqual(pin["expected_meter_address"], prov["meter_addr"])
                        self.assertEqual(pin["region"], "us-east-1")
                        self.assertEqual(pin["gpu_model"], "NVIDIA H100 80GB")

                        last_chat = after_chat["last_receipt"]
                        self.assertIsNotNone(last_chat)
                        self.assertEqual(last_chat["job_id"], chat_res.job_id_hex)
                        self.assertEqual(last_chat["channel_id"], chat_res.channel_id_hex)
                        self.assertEqual(last_chat["model"], MODEL_ID)
                        self.assertEqual(last_chat["provider_url"], prov["base_url"])
                        self.assertEqual(
                            last_chat["actual_charge_micro_usdc"], chat_res.charge_micro_usdc
                        )
                        self.assertIsInstance(last_chat["timestamp"], int)
                        self.assertIn("receipt", last_chat)
                        self.assertEqual(last_chat["receipt"]["job"], chat_res.job_id_hex)
                        self.assertIn("witness_sig", last_chat)

                        # 4. Streaming chat via proxy updates last_receipt
                        stream_req = Request(
                            f"{proxy.base_url}/v1/chat/completions",
                            data=json.dumps(
                                {
                                    "model": MODEL_ID,
                                    "messages": [{"role": "user", "content": secret_prompt_marker + " stream"}],
                                    "max_tokens": 24,
                                    "temperature": 0.0,
                                    "stream": True,
                                }
                            ).encode("utf-8"),
                            headers={
                                "Content-Type": "application/json",
                                "Authorization": f"Bearer {token}",
                            },
                            method="POST",
                        )
                        with urlopen(stream_req, timeout=15) as sresp:
                            self.assertEqual(sresp.status, 200)
                            sbody = sresp.read().decode("utf-8")
                        schunks, saw_done = _parse_sse_body(sbody)
                        self.assertTrue(saw_done)
                        stream_job_id = schunks[-1]["timp"]["job_id"]

                        after_stream = _get_proof()
                        last_stream = after_stream["last_receipt"]
                        self.assertIsNotNone(last_stream)
                        self.assertEqual(last_stream["job_id"], stream_job_id)
                        self.assertNotEqual(last_stream["job_id"], chat_res.job_id_hex)
                        self.assertIn("receipt", last_stream)
                        self.assertIn("witness_sig", last_stream)
                    finally:
                        proxy.stop()


if __name__ == "__main__":
    unittest.main()
