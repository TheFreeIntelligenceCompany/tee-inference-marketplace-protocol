"""End-to-end tests for the 4-layer DRY TIMP buyer DX stack:

1. Core `TimpClient` auto-pilot (auto-discover, auto-open, zero-RPC reuse,
   `KeeperService` settlement, live `status()`, and expired-channel `reclaim()`).
2. Drop-in OpenAI Python SDK (`from timp import OpenAI`).
3. Unified CLI (`timp` / `python -m timp`) & `AutoPilotProxyServer` (`timp up`)
   serving stock OpenAI HTTP requests without `Idempotency-Key`.
4. MCP JSON-RPC 2.0 server (`MCPServer` and `serve_stdio`).

All 4 layers are exercised end-to-end against a real local Cancun Anvil chain,
real TLS-enabled `ProviderServer`, and real `KeeperService`.
"""

from __future__ import annotations

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import dataclass
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Iterator
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from web3 import Web3

from timp import OpenAI, TimpClient, TimpConfig
from timp.cli import AutoPilotProxyServer, main as cli_main
from timp.enclave import LocalDevSigner
from timp.keeper import KeeperService
from timp.mcp_server import MCPServer, PROTOCOL_VERSION, serve_stdio
from timp.provider import (
    AdmissionJournal,
    DeterministicDevBackend,
    ProviderConfig,
    ProviderServer,
    ProviderService,
    Web3ChannelVerifier,
)
from timp.wire import address_from_privkey

PROTOCOL_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_OUT = PROTOCOL_ROOT / "contracts" / "out"
MODEL_ID = "timp-dx-e2e-v1"
RATES: tuple[int, int, int, int] = (3_000_000, 1_000_000, 2_000_000, 4_000_000)


def _load_artifact(contract_name: str) -> dict[str, Any]:
    path = CONTRACTS_OUT / f"{contract_name}.sol" / f"{contract_name}.json"
    if not path.exists():
        raise FileNotFoundError(
            f"Compiled Foundry artifact not found at {path}. "
            f"Run `forge build` in {PROTOCOL_ROOT / 'contracts'} first."
        )
    return json.loads(path.read_text(encoding="utf-8"))


def _deploy(
    w3: Web3, deployer: str, contract_name: str, *ctor_args: Any
) -> tuple[Any, list[dict[str, Any]]]:
    artifact = _load_artifact(contract_name)
    abi = artifact["abi"]
    bytecode = artifact["bytecode"]["object"]
    factory = w3.eth.contract(abi=abi, bytecode=bytecode)
    tx_hash = factory.constructor(*ctor_args).transact({"from": deployer, "gas": 6_000_000})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    assert receipt["status"] == 1, f"failed to deploy {contract_name}"
    return w3.eth.contract(address=receipt["contractAddress"], abi=abi), abi


@dataclass
class _LiveStack:
    w3: Web3
    rpc_url: str
    usdc: Any
    channel_contract: Any
    deployer: str
    provider_addr: str
    keeper_addr: str
    meter_addr: str
    provider_url: str
    provider_spki: bytes
    keeper: KeeperService
    workdir: Path

    def fund_buyer(self, usdc_amount: int = 500_000) -> tuple[str, str]:
        """Generate a fresh buyer keypair and fund it with 1 ETH and `usdc_amount` MockUSDC."""
        sk = SigningKey()
        addr = address_from_privkey(sk)
        eth_tx = self.w3.eth.send_transaction(
            {"from": self.deployer, "to": addr, "value": 10**18}
        )
        self.w3.eth.wait_for_transaction_receipt(eth_tx)
        mint_tx = self.usdc.functions.mint(addr, usdc_amount).transact({"from": self.deployer})
        self.w3.eth.wait_for_transaction_receipt(mint_tx)
        return "0x" + sk.secret.hex(), addr

    def advance_time(self, seconds: int) -> None:
        """Advance Anvil block timestamp by `seconds` and mine a block."""
        self.w3.provider.make_request("evm_increaseTime", [int(seconds)])
        self.w3.provider.make_request("evm_mine", [])


@contextmanager
def _live_stack() -> Iterator[_LiveStack]:
    """Start local Cancun Anvil, deploy contracts, start TLS ProviderServer + KeeperService."""
    if shutil.which("anvil") is None:
        raise RuntimeError("`anvil` binary not found in PATH")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        anvil_port = sock.getsockname()[1]

    rpc_url = f"http://127.0.0.1:{anvil_port}"
    proc = subprocess.Popen(
        [
            "anvil",
            "--host",
            "127.0.0.1",
            "--port",
            str(anvil_port),
            "--hardfork",
            "cancun",
            "--chain-id",
            "31337",
            "--block-time",
            "1",
            "--mnemonic-random",
            "12",
            "--no-cors",
            "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )

    with tempfile.TemporaryDirectory(prefix="timp_dx_e2e_") as td:
        workdir = Path(td)
        provider_journal: AdmissionJournal | None = None
        provider_server: ProviderServer | None = None
        provider_thread: threading.Thread | None = None
        try:
            w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 15}))
            for _ in range(150):
                if proc.poll() is not None:
                    stderr = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
                    raise RuntimeError(f"local Anvil failed to start: {stderr}")
                if w3.is_connected():
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("timed out waiting for local Anvil RPC")

            deployer = w3.eth.accounts[0]
            provider_addr = w3.eth.accounts[1]
            keeper_addr = w3.eth.accounts[2]

            usdc, _ = _deploy(w3, deployer, "MockUSDC")
            channel_contract, delivery_abi = _deploy(
                w3, deployer, "DeliveryChannel", usdc.address
            )

            meter_signer = LocalDevSigner(model_id=MODEL_ID)
            provider_journal = AdmissionJournal(workdir / "provider.db")
            provider_w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 15}))
            verifier = Web3ChannelVerifier(
                provider_w3,
                channel_contract.address,
                confirmations=1,
                anchor_cache_ttl_sec=0.1,
            )
            outbox_token = "timp-dx-outbox-" + secrets.token_hex(12)

            provider_service = ProviderService(
                ProviderConfig(
                    provider_address=provider_addr,
                    chain_id=31337,
                    contract_address=channel_contract.address,
                    model_id=MODEL_ID,
                    rates=RATES,
                    min_margin_seconds=30,
                    outbox_bearer_token=outbox_token,
                ),
                signer=meter_signer,
                journal=provider_journal,
                backend=DeterministicDevBackend(model_id=MODEL_ID, reasoning_ratio=0.2),
                verifier=verifier,
            )
            provider_server = ProviderServer(
                ("127.0.0.1", 0),
                provider_service,
                tls_enabled=True,
                tls_cert_path=workdir / "provider-cert.pem",
                tls_key_path=workdir / "provider-key.pem",
            )
            provider_thread = threading.Thread(
                target=provider_server.serve_forever,
                name="timp-dx-test-provider",
                daemon=True,
            )
            provider_thread.start()

            assert provider_server.tls_pubkey_sha256 is not None
            keeper_w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 15}))
            keeper_contract = keeper_w3.eth.contract(
                address=channel_contract.address, abi=delivery_abi
            )
            keeper = KeeperService(
                keeper_w3,
                keeper_contract,
                sender=keeper_addr,
                provider_urls=[provider_server.base_url],
                max_batch=8,
                deadline_margin_sec=10,
                origin_auth_headers={
                    provider_server.base_url: {"Authorization": f"Bearer {outbox_token}"},
                },
                allowed_identities_by_origin={
                    provider_server.base_url: [(provider_addr, meter_signer.address)],
                },
                origin_tls_pins={
                    provider_server.base_url: provider_server.tls_pubkey_sha256,
                },
                confirmations=1,
                quarantine_path=workdir / "keeper-quarantine.json",
            )

            yield _LiveStack(
                w3=w3,
                rpc_url=rpc_url,
                usdc=usdc,
                channel_contract=channel_contract,
                deployer=deployer,
                provider_addr=provider_addr,
                keeper_addr=keeper_addr,
                meter_addr=meter_signer.address,
                provider_url=provider_server.base_url,
                provider_spki=provider_server.tls_pubkey_sha256,
                keeper=keeper,
                workdir=workdir,
            )
        finally:
            if provider_server is not None:
                try:
                    provider_server.shutdown()
                    provider_server.server_close()
                except Exception:
                    pass
            if provider_thread is not None:
                provider_thread.join(timeout=5.0)
            if provider_journal is not None:
                try:
                    provider_journal.close()
                except Exception:
                    pass
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def _http_request_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    bearer: str | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], Any]:
    headers: dict[str, str] = {"Accept": "application/json"}
    if bearer is not None:
        headers["Authorization"] = f"Bearer {bearer}"
    body: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    if extra_headers:
        headers.update(extra_headers)
    req = Request(url, data=body, headers=headers, method=method)
    with urlopen(req, timeout=timeout) as resp:
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        raw = resp.read().decode("utf-8")
        if "text/event-stream" in resp_headers.get("content-type", ""):
            return int(resp.status), resp_headers, raw
        return int(resp.status), resp_headers, json.loads(raw)


class TestSdkCliMcpE2E(unittest.TestCase):
    """End-to-end verification across TimpClient, OpenAI SDK, CLI/Proxy, and MCP Server."""

    def test_sdk_explicit_gpu_requirement_reaches_timp_client_config(self) -> None:
        from timp import ProviderEntry, ProviderRegistry

        entry = ProviderEntry(
            provider_id="sdk-gpu",
            url="https://gpu.example.test",
            models=[MODEL_ID],
            chain_id=31337,
            contract_address="0x3333333333333333333333333333333333333333",
            require_gpu_attestation=True,
            gpu_policy={
                "ueid": "0x" + "22" * 20,
                "hwmodel": "NVIDIA H100",
                "driver_version": "550.90.07",
                "vbios_version": "96.00.9F.00.01",
            },
        )
        with patch("timp.sdk.TimpClient") as client_type:
            client = OpenAI(
                rpc_url="http://127.0.0.1:8545",
                contract="0x3333333333333333333333333333333333333333",
                registry=ProviderRegistry.from_entries([entry]),
                private_key="0x" + "11" * 32,
                attestation_verifier=lambda *_args: None,
                require_gpu_attestation=True,
            )
            self.assertIs(client._client, client_type.return_value)
            cfg = client_type.call_args.args[0]
            self.assertTrue(cfg.require_gpu_attestation)

    def test_timp_client_autopilot_status_settlement_and_reclaim(self) -> None:
        with _live_stack() as stack:
            initial_usdc = 500_000
            buyer_pk, buyer_addr = stack.fund_buyer(initial_usdc)

            cfg = TimpConfig(
                rpc_url=stack.rpc_url,
                contract_address=stack.channel_contract.address,
                provider_urls=(stack.provider_url,),
                private_key=buyer_pk,
                db_path=stack.workdir / "client_wallet.db",
                expected_chain_id=31337,
                budget_micro_usdc=200_000,
                channel_deadline_sec=600,
                confirmations=1,
                allow_unverified_dev_attestation=True,
                allow_insecure_http=False,
            )

            with TimpClient(cfg) as client:
                # 1. First chat() auto-discovers provider, opens channel on Anvil, returns verified result.
                nonce_before_first = stack.w3.eth.get_transaction_count(buyer_addr)
                res1 = client.chat(
                    model=MODEL_ID,
                    messages=[{"role": "user", "content": "Hello TIMP auto-pilot!"}],
                    max_tokens=32,
                    temperature=0.0,
                )
                nonce_after_first = stack.w3.eth.get_transaction_count(buyer_addr)
                self.assertGreater(
                    nonce_after_first,
                    nonce_before_first,
                    "first chat() should auto-open a channel on-chain",
                )
                self.assertTrue(res1.content)
                self.assertEqual(res1.model, MODEL_ID)
                self.assertFalse(res1.recovered_from_chain)
                self.assertGreater(res1.charge_micro_usdc, 0)
                self.assertTrue(res1.channel_id_hex.startswith("0x"))

                # 2. Second chat() reuses the existing channel with ZERO new chain transactions.
                nonce_before_second = stack.w3.eth.get_transaction_count(buyer_addr)
                res2 = client.chat(
                    model=MODEL_ID,
                    messages=[{"role": "user", "content": "Second call should reuse channel."}],
                    max_tokens=32,
                    temperature=0.0,
                )
                nonce_after_second = stack.w3.eth.get_transaction_count(buyer_addr)
                self.assertEqual(
                    nonce_after_second,
                    nonce_before_second,
                    "second chat() must reuse the active channel with 0 new chain txs",
                )
                self.assertEqual(res2.channel_id_hex, res1.channel_id_hex)
                self.assertNotEqual(res2.job_id_hex, res1.job_id_hex)
                self.assertTrue(res2.content)
                self.assertGreater(res2.charge_micro_usdc, 0)

                # 3. KeeperService batch-settles both claims on-chain.
                report = stack.keeper.settle_once()
                self.assertEqual(report.settled_count, 2)
                provider_credit = int(
                    stack.channel_contract.functions.credit(stack.provider_addr).call()
                )
                total_charged = res1.charge_micro_usdc + res2.charge_micro_usdc
                self.assertEqual(provider_credit, total_charged)

                # 4. status() reports live ETH/USDC balances and active channel.
                st = client.status()
                self.assertEqual(st.buyer_address, buyer_addr)
                self.assertEqual(st.chain_id, 31337)
                self.assertGreater(st.eth_balance_wei, 0)
                self.assertEqual(len(st.active_channels), 1)
                self.assertEqual(st.active_channels[0]["channel_id"], res1.channel_id_hex)
                self.assertEqual(st.active_channels[0]["model"], MODEL_ID)
                deposit_used = int(st.active_channels[0]["deposit_micro_usdc"])
                self.assertEqual(st.usdc_balance_micro, initial_usdc - deposit_used)
                self.assertGreater(st.total_remaining_micro_usdc, 0)

                # 5. Advance chain time past channel deadline and reclaim() unused USDC.
                stack.advance_time(1200)
                reclaim_res = client.reclaim()
                self.assertEqual(reclaim_res.errors, [])
                self.assertEqual(reclaim_res.closed_channels, [res1.channel_id_hex])
                self.assertIsNotNone(reclaim_res.withdraw_tx_hash)
                expected_refund = deposit_used - total_charged
                self.assertEqual(reclaim_res.withdrawn_micro_usdc, expected_refund)

                final_buyer_usdc = int(stack.usdc.functions.balanceOf(buyer_addr).call())
                self.assertEqual(final_buyer_usdc, initial_usdc - total_charged)

    def test_dropin_openai_sdk_e2e(self) -> None:
        with _live_stack() as stack:
            buyer_pk, buyer_addr = stack.fund_buyer(500_000)

            with OpenAI(
                rpc_url=stack.rpc_url,
                contract=stack.channel_contract.address,
                providers=[stack.provider_url],
                budget_usd=0.25,
                private_key=buyer_pk,
                db_path=stack.workdir / "sdk_wallet.db",
                expected_chain_id=31337,
                allow_unverified_dev_attestation=True,
                allow_insecure_http=False,
                confirmations=1,
            ) as client:
                # 1. client.models.list() discovers the provider's model.
                models = client.models.list()
                self.assertEqual(models.object, "list")
                self.assertEqual(len(models), 1)
                self.assertEqual(models.data[0].id, MODEL_ID)
                self.assertEqual(models.data[0].rates, list(RATES))
                self.assertFalse(models.data[0].has_active_channel)

                # 2. client.chat.completions.create(...) works with zero manual channel setup.
                completion = client.chat.completions.create(
                    model=MODEL_ID,
                    messages=[{"role": "user", "content": "Hello from drop-in OpenAI SDK!"}],
                    max_tokens=24,
                    temperature=0.0,
                )
                self.assertEqual(completion.object, "chat.completion")
                self.assertEqual(completion.model, MODEL_ID)
                self.assertEqual(len(completion.choices), 1)
                self.assertEqual(completion.choices[0].message.role, "assistant")
                self.assertTrue(completion.choices[0].message.content)
                self.assertGreater(completion.usage.total_tokens, 0)
                self.assertIn("channel_id", completion.timp)
                self.assertGreater(completion.timp["charge_micro_usdc"], 0)
                self.assertEqual(completion.model_dump(), completion.to_dict())

                # 3. After auto-opening, models.list() marks has_active_channel=True and status() reflects it.
                models_after = client.models.list()
                self.assertTrue(models_after.data[0].has_active_channel)
                st = client.status()
                self.assertEqual(st.buyer_address, buyer_addr)
                self.assertEqual(len(st.active_channels), 1)

    def test_cli_and_autopilot_proxy_e2e(self) -> None:
        with _live_stack() as stack:
            buyer_pk, buyer_addr = stack.fund_buyer(500_000)
            key_file = stack.workdir / "buyer.key"
            key_file.write_text(buyer_pk + "\n", encoding="utf-8")
            os.chmod(key_file, 0o600)
            db_path = stack.workdir / "cli_wallet.db"
            reader_key_path = stack.workdir / "cli.reader.key"

            # 1. `python -m timp --help` succeeds and lists all subcommands.
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PROTOCOL_ROOT)
            help_proc = subprocess.run(
                [sys.executable, "-m", "timp", "--help"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
            for cmd in ("up", "chat", "models", "status", "reclaim", "mcp"):
                self.assertIn(cmd, help_proc.stdout)

            common_args = [
                "--rpc-url",
                stack.rpc_url,
                "--contract",
                stack.channel_contract.address,
                "--providers",
                stack.provider_url,
                "--private-key-file",
                str(key_file),
                "--db",
                str(db_path),
                "--reader-key-file",
                str(reader_key_path),
                "--expected-chain-id",
                "31337",
                "--confirmations",
                "1",
                "--budget-usd",
                "0.25",
                "--allow-unverified-dev-attestation",
            ]

            def _run_cli(sub_args: list[str]) -> tuple[int, str, str]:
                out = io.StringIO()
                err = io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = cli_main(sub_args)
                return rc, out.getvalue(), err.getvalue()

            # 2. `timp models --json`
            rc, out, err = _run_cli(["models", "--json", *common_args])
            self.assertEqual(rc, 0, err)
            models_json = json.loads(out)
            self.assertEqual(len(models_json), 1)
            self.assertEqual(models_json[0]["id"], MODEL_ID)

            # 3. `timp chat --model ... --json`
            rc, out, err = _run_cli(
                [
                    "chat",
                    "Hello from timp CLI!",
                    "--model",
                    MODEL_ID,
                    "--max-tokens",
                    "24",
                    "--json",
                    *common_args,
                ]
            )
            self.assertEqual(rc, 0, err)
            chat_json = json.loads(out)
            self.assertEqual(chat_json["model"], MODEL_ID)
            self.assertTrue(chat_json["content"])
            self.assertGreater(chat_json["charge_micro_usdc"], 0)

            # 4. `timp status --json`
            rc, out, err = _run_cli(["status", "--json", *common_args])
            self.assertEqual(rc, 0, err)
            status_json = json.loads(out)
            self.assertEqual(status_json["buyer_address"], buyer_addr)
            self.assertEqual(len(status_json["active_channels"]), 1)

            # 5. AutoPilotProxyServer (`timp up`) serving stock OpenAI POST /v1/chat/completions
            #    WITHOUT any Idempotency-Key header!
            proxy_token = "timp-proxy-test-" + secrets.token_hex(8)
            proxy_cfg = TimpConfig(
                rpc_url=stack.rpc_url,
                contract_address=stack.channel_contract.address,
                provider_urls=(stack.provider_url,),
                private_key=buyer_pk,
                db_path=db_path,
                reader_key_path=reader_key_path,
                expected_chain_id=31337,
                budget_micro_usdc=250_000,
                confirmations=1,
                allow_unverified_dev_attestation=True,
            )
            with TimpClient(proxy_cfg) as proxy_client:
                proxy = AutoPilotProxyServer(
                    ("127.0.0.1", 0),
                    proxy_client,
                    api_key=proxy_token,
                    default_max_tokens=24,
                )
                proxy.start_background()
                try:
                    # Healthz works without auth; /v1/models requires auth.
                    status_code, _, health = _http_request_json(f"{proxy.base_url}/healthz")
                    self.assertEqual(status_code, 200)
                    self.assertEqual(health["status"], "ok")

                    with self.assertRaises(HTTPError) as ctx:
                        _http_request_json(f"{proxy.base_url}/v1/models")
                    self.assertEqual(ctx.exception.code, 401)

                    status_code, _, models_resp = _http_request_json(
                        f"{proxy.base_url}/v1/models",
                        bearer=proxy_token,
                    )
                    self.assertEqual(status_code, 200)
                    self.assertEqual(models_resp["object"], "list")
                    self.assertEqual(models_resp["data"][0]["id"], MODEL_ID)

                    # Stock OpenAI request with NO Idempotency-Key header -> 0 new chain txs (reuses CLI channel).
                    nonce_before = stack.w3.eth.get_transaction_count(buyer_addr)
                    status_code, resp_headers, completion = _http_request_json(
                        f"{proxy.base_url}/v1/chat/completions",
                        method="POST",
                        bearer=proxy_token,
                        payload={
                            "model": MODEL_ID,
                            "messages": [
                                {"role": "user", "content": "Stock OpenAI call without Idempotency-Key"}
                            ],
                            "max_tokens": 24,
                            "temperature": 0.0,
                        },
                    )
                    self.assertEqual(status_code, 200)
                    self.assertEqual(stack.w3.eth.get_transaction_count(buyer_addr), nonce_before)
                    self.assertEqual(resp_headers["x-timp-channel"], chat_json["channel_id_hex"])
                    self.assertGreater(int(resp_headers["x-timp-charge"]), 0)
                    self.assertTrue(completion["choices"][0]["message"]["content"])

                    # Streaming SSE support without Idempotency-Key.
                    status_code, sse_headers, sse_body = _http_request_json(
                        f"{proxy.base_url}/v1/chat/completions",
                        method="POST",
                        bearer=proxy_token,
                        payload={
                            "model": MODEL_ID,
                            "messages": [{"role": "user", "content": "Stream me a reply"}],
                            "max_tokens": 16,
                            "stream": True,
                        },
                    )
                    self.assertEqual(status_code, 200)
                    self.assertIn("text/event-stream", sse_headers["content-type"])
                    self.assertIn("data: [DONE]", sse_body)
                finally:
                    proxy.stop()

    def test_mcp_server_and_serve_stdio_e2e(self) -> None:
        with _live_stack() as stack:
            initial_usdc = 500_000
            buyer_pk, buyer_addr = stack.fund_buyer(initial_usdc)

            cfg = TimpConfig(
                rpc_url=stack.rpc_url,
                contract_address=stack.channel_contract.address,
                provider_urls=(stack.provider_url,),
                private_key=buyer_pk,
                db_path=stack.workdir / "mcp_wallet.db",
                expected_chain_id=31337,
                budget_micro_usdc=200_000,
                channel_deadline_sec=600,
                confirmations=1,
                allow_unverified_dev_attestation=True,
                allow_insecure_http=False,
            )

            with TimpClient(cfg) as client:
                # 1. Exercise full JSON-RPC 2.0 session over serve_stdio:
                #    initialize -> notifications/initialized -> tools/list ->
                #    tools/call timp_models -> tools/call timp_chat -> tools/call timp_status
                requests = [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "timp_models", "arguments": {}},
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "timp_chat",
                            "arguments": {
                                "model": MODEL_ID,
                                "messages": [{"role": "user", "content": "Hello via MCP stdio!"}],
                                "max_tokens": 24,
                                "temperature": 0.0,
                            },
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "timp_status", "arguments": {}},
                    },
                ]
                in_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
                out_buf = io.StringIO()

                rc = serve_stdio(client, stdin=in_buf, stdout=out_buf)
                self.assertEqual(rc, 0)

                responses = [
                    json.loads(line)
                    for line in out_buf.getvalue().splitlines()
                    if line.strip()
                ]
                # Notification produces no response -> 5 responses for 6 messages.
                self.assertEqual(len(responses), 5)
                by_id = {r["id"]: r for r in responses}

                # id=1: initialize
                init_res = by_id[1]["result"]
                self.assertEqual(init_res["protocolVersion"], PROTOCOL_VERSION)
                self.assertIn("tools", init_res["capabilities"])

                # id=2: tools/list
                tool_names = {t["name"] for t in by_id[2]["result"]["tools"]}
                self.assertEqual(
                    tool_names,
                    {"timp_chat", "timp_models", "timp_status", "timp_reclaim"},
                )

                # id=3: timp_models
                models_call = by_id[3]["result"]
                self.assertFalse(models_call["isError"])
                models_payload = json.loads(models_call["content"][0]["text"])
                self.assertEqual(models_payload["models"][0]["id"], MODEL_ID)

                # id=4: timp_chat
                chat_call = by_id[4]["result"]
                self.assertFalse(chat_call["isError"])
                chat_payload = json.loads(chat_call["content"][0]["text"])
                self.assertEqual(chat_payload["model"], MODEL_ID)
                self.assertTrue(chat_payload["content"])
                self.assertGreater(chat_payload["charge_micro_usdc"], 0)
                channel_id_hex = chat_payload["channel_id"]

                # id=5: timp_status
                status_call = by_id[5]["result"]
                self.assertFalse(status_call["isError"])
                status_payload = json.loads(status_call["content"][0]["text"])
                self.assertEqual(status_payload["buyer_address"], buyer_addr)
                self.assertEqual(len(status_payload["active_channels"]), 1)
                self.assertEqual(
                    status_payload["active_channels"][0]["channel_id"], channel_id_hex
                )

                # 2. Settle with KeeperService, expire channel on Anvil, and call timp_reclaim via MCPServer.
                report = stack.keeper.settle_once()
                self.assertEqual(report.settled_count, 1)
                stack.advance_time(1200)

                server = MCPServer(client)
                reclaim_msg = server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {"name": "timp_reclaim", "arguments": {}},
                    }
                )
                assert reclaim_msg is not None
                self.assertFalse(reclaim_msg["result"]["isError"])
                reclaim_payload = json.loads(reclaim_msg["result"]["content"][0]["text"])
                self.assertEqual(reclaim_payload["errors"], [])
                self.assertEqual(reclaim_payload["closed_channels"], [channel_id_hex])
                self.assertGreater(reclaim_payload["withdrawn_micro_usdc"], 0)
                self.assertIsNotNone(reclaim_payload["withdraw_tx_hash"])

                # 3. Verify private key is never leaked in any response or error payload.
                err_msg = server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "timp_chat",
                            "arguments": {
                                "model": "nonexistent-model-xyz",
                                "messages": [{"role": "user", "content": "hi"}],
                            },
                        },
                    }
                )
                assert err_msg is not None
                self.assertTrue(err_msg["result"]["isError"])
                self.assertNotIn(buyer_pk, json.dumps(err_msg))
                self.assertNotIn(buyer_pk[2:], json.dumps(err_msg))


if __name__ == "__main__":
    unittest.main()
