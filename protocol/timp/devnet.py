"""Single-command local TIMP v1 devnet orchestrator and live smoke tester.

Runnable via:
    python -m timp.devnet [options]
    ./protocol/devnet.sh [options]

Orchestrates an ephemeral local Cancun Anvil chain, deploys `MockUSDC` and
`DeliveryChannel`, launches a TLS-enabled `ProviderServer` (with either
`DeterministicDevBackend` or `OpenAICompatBackend`), enrolls the provider's TLS
SPKI pin in `BuyerWallet`, opens a funded channel on-chain, starts an
OpenAI-compatible `BuyerProxyServer` (SPKI-pinned HTTPS + background
reconciliation), and runs `KeeperService` to batch-settle claims on-chain.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from nacl.public import PrivateKey as X25519PrivateKey
from web3 import Web3

from timp.buyer import BuyerProxyServer, BuyerWallet
from timp.enclave import LocalDevSigner
from timp.keeper import KeeperService
from timp.provider import (
    AdmissionJournal,
    DeterministicDevBackend,
    InferenceBackend,
    OpenAICompatBackend,
    ProviderConfig,
    ProviderServer,
    ProviderService,
    Web3ChannelVerifier,
)
from timp.recovery import RecoveryReader
from timp.wire import address_from_privkey

PROTOCOL_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_DIR = PROTOCOL_ROOT / "contracts"
CONTRACTS_OUT = CONTRACTS_DIR / "out"

DEVNET_CHAIN_ID = 31337
DEVNET_API_KEY = "timp-dev-key"
DEFAULT_MODEL_ID = "timp-dev-v1"
DEFAULT_RATES: tuple[int, int, int, int] = (3_000_000, 1_000_000, 2_000_000, 4_000_000)
DEFAULT_DEPOSIT_MICRO_USDC = 1_000_000  # 1.00 USDC
DEFAULT_CHANNEL_TTL_SECONDS = 86_400


def _allocate_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _artifact_path(contract_name: str) -> Path:
    return CONTRACTS_OUT / f"{contract_name}.sol" / f"{contract_name}.json"


def ensure_contract_artifacts(*, quiet: bool = False) -> None:
    """Ensure compiled Foundry artifacts exist, running `forge build` if missing."""
    required = (_artifact_path("DeliveryChannel"), _artifact_path("MockUSDC"))
    if all(path.exists() for path in required):
        return
    if shutil.which("forge") is None:
        missing = ", ".join(str(p) for p in required if not p.exists())
        raise RuntimeError(
            f"Compiled Foundry artifacts missing ({missing}) and `forge` was not found in PATH. "
            f"Install Foundry and run `forge build` in {CONTRACTS_DIR}."
        )
    if not quiet:
        print(f"[devnet] Compiling contracts in {CONTRACTS_DIR} via `forge build`...", file=sys.stderr)
    subprocess.run(
        ["forge", "build"],
        cwd=str(CONTRACTS_DIR),
        check=True,
        stdout=subprocess.DEVNULL if quiet else sys.stderr,
        stderr=sys.stderr,
    )
    for path in required:
        if not path.exists():
            raise FileNotFoundError(f"Expected Foundry artifact still missing after build: {path}")


def _load_artifact(contract_name: str) -> dict[str, Any]:
    path = _artifact_path(contract_name)
    if not path.exists():
        raise FileNotFoundError(f"Compiled Foundry artifact not found at {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _start_anvil(port: int) -> tuple[subprocess.Popen[bytes], Web3, str, int]:
    if shutil.which("anvil") is None:
        raise RuntimeError("`anvil` binary not found in PATH. Install Foundry to run the local devnet.")

    bound_port = _allocate_free_port() if port == 0 else int(port)
    rpc_url = f"http://127.0.0.1:{bound_port}"
    proc = subprocess.Popen(
        [
            "anvil",
            "--host",
            "127.0.0.1",
            "--port",
            str(bound_port),
            "--hardfork",
            "cancun",
            "--chain-id",
            str(DEVNET_CHAIN_ID),
            "--mnemonic-random",
            "12",
            "--no-cors",
            "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 15}))
        for _ in range(200):
            if proc.poll() is not None:
                stderr = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
                raise RuntimeError(f"local Anvil failed to start on port {bound_port}: {stderr}")
            if w3.is_connected():
                break
            time.sleep(0.05)
        else:
            raise RuntimeError(f"timed out waiting for local Anvil RPC at {rpc_url}")

        actual_chain_id = int(w3.eth.chain_id)
        if actual_chain_id != DEVNET_CHAIN_ID:
            raise RuntimeError(f"unexpected Anvil chain_id {actual_chain_id}, expected {DEVNET_CHAIN_ID}")
        return proc, w3, rpc_url, bound_port
    except BaseException:
        _stop_anvil(proc)
        raise


def _stop_anvil(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _deploy_contract(
    w3: Web3,
    deployer: str,
    contract_name: str,
    *ctor_args: Any,
) -> tuple[Any, list[dict[str, Any]]]:
    artifact = _load_artifact(contract_name)
    abi = artifact["abi"]
    bytecode = artifact["bytecode"]["object"]
    factory = w3.eth.contract(abi=abi, bytecode=bytecode)
    tx_hash = factory.constructor(*ctor_args).transact({"from": deployer, "gas": 6_000_000})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    if int(receipt["status"]) != 1:
        raise RuntimeError(f"failed to deploy {contract_name}")
    return w3.eth.contract(address=receipt["contractAddress"], abi=abi), abi


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    *,
    bearer: str,
    idempotency_key: str | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {bearer}",
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    req = Request(url, data=body, headers=headers, method="POST")
    with urlopen(req, timeout=timeout) as resp:
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        data = json.loads(resp.read().decode("utf-8"))
        return int(resp.status), resp_headers, data


@dataclass
class DevnetStack:
    """Running local TIMP v1 devnet stack with deterministic teardown."""

    temp_dir: tempfile.TemporaryDirectory[str]
    workdir: Path
    anvil_proc: subprocess.Popen[bytes]
    w3: Web3
    rpc_url: str
    chain_id: int
    usdc_address: str
    delivery_channel_address: str
    delivery_abi: list[dict[str, Any]]
    deployer_address: str
    buyer_address: str
    buyer_sk: SigningKey
    buyer_reader_sk: X25519PrivateKey
    provider_address: str
    meter_address: str
    keeper_address: str
    model_id: str
    deposit: int
    deadline: int
    channel_id: bytes
    spki_pin: bytes
    outbox_token: str
    proxy_api_key: str
    provider_journal: AdmissionJournal
    provider_server: ProviderServer
    provider_thread: threading.Thread
    buyer_wallet: BuyerWallet
    buyer_proxy: BuyerProxyServer
    keeper: KeeperService
    keeper_thread: threading.Thread | None = None

    def start_keeper_background(self, poll_interval_sec: float) -> threading.Thread:
        if self.keeper_thread is not None and self.keeper_thread.is_alive():
            return self.keeper_thread
        thread = threading.Thread(
            target=self.keeper.run_forever,
            kwargs={"poll_interval_sec": poll_interval_sec},
            name="timp-devnet-keeper",
            daemon=True,
        )
        thread.start()
        self.keeper_thread = thread
        return thread

    def close(self) -> None:
        try:
            self.keeper.stop()
        except Exception:
            pass
        if self.keeper_thread is not None:
            self.keeper_thread.join(timeout=5.0)
            self.keeper_thread = None
        try:
            self.buyer_proxy.stop()
        except Exception:
            pass
        try:
            self.provider_server.shutdown()
            self.provider_server.server_close()
        except Exception:
            pass
        self.provider_thread.join(timeout=5.0)
        try:
            self.buyer_wallet.close()
        except Exception:
            pass
        try:
            self.provider_journal.close()
        except Exception:
            pass
        try:
            _stop_anvil(self.anvil_proc)
        except Exception:
            pass
        try:
            self.temp_dir.cleanup()
        except Exception:
            pass

    def __enter__(self) -> DevnetStack:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def launch_devnet(
    *,
    anvil_port: int,
    provider_port: int,
    proxy_port: int,
    deposit: int,
    keeper_interval: float,
    upstream_url: str | None = None,
    upstream_model: str | None = None,
    upstream_api_key: str | None = None,
    quiet: bool = False,
) -> DevnetStack:
    """Provision and start all devnet services inside a fresh temporary directory."""
    if deposit <= 0:
        raise ValueError("--deposit must be a positive integer (micro-USDC)")
    if keeper_interval <= 0:
        raise ValueError("--keeper-interval must be positive")

    ensure_contract_artifacts(quiet=quiet)
    temp_dir = tempfile.TemporaryDirectory(prefix="timp_devnet_")
    workdir = Path(temp_dir.name)

    anvil_proc: subprocess.Popen[bytes] | None = None
    provider_journal: AdmissionJournal | None = None
    provider_server: ProviderServer | None = None
    provider_thread: threading.Thread | None = None
    buyer_wallet: BuyerWallet | None = None
    buyer_proxy: BuyerProxyServer | None = None

    try:
        # 1. Start Anvil and deploy MockUSDC + DeliveryChannel.
        anvil_proc, w3, rpc_url, _bound_anvil_port = _start_anvil(anvil_port)
        deployer = w3.eth.accounts[0]
        provider_addr = w3.eth.accounts[1]
        keeper_addr = w3.eth.accounts[2]

        usdc, _ = _deploy_contract(w3, deployer, "MockUSDC")
        channel_contract, delivery_abi = _deploy_contract(
            w3, deployer, "DeliveryChannel", usdc.address
        )

        # 2. Create buyer keys and fund buyer with ETH + MockUSDC.
        buyer_sk = SigningKey()
        buyer_addr = address_from_privkey(buyer_sk)
        buyer_reader_sk = X25519PrivateKey.generate()

        eth_tx = w3.eth.send_transaction({"from": deployer, "to": buyer_addr, "value": 10**18})
        w3.eth.wait_for_transaction_receipt(eth_tx)
        mint_tx = usdc.functions.mint(buyer_addr, deposit).transact({"from": deployer})
        w3.eth.wait_for_transaction_receipt(mint_tx)

        # 3. Start TLS-enabled ProviderServer with persistent temp cert/key & bearer outbox.
        model_id = upstream_model or DEFAULT_MODEL_ID
        backend: InferenceBackend
        if upstream_url:
            backend = OpenAICompatBackend(
                upstream_url,
                upstream_model=upstream_model,
                api_key=upstream_api_key,
            )
        else:
            backend = DeterministicDevBackend(model_id=model_id, reasoning_ratio=0.2)

        meter_signer = LocalDevSigner(model_id=model_id)
        provider_journal = AdmissionJournal(workdir / "provider.db")
        provider_w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 15}))
        verifier = Web3ChannelVerifier(provider_w3, channel_contract.address, confirmations=1)
        outbox_token = "timp-dev-outbox-" + secrets.token_hex(12)

        provider_service = ProviderService(
            ProviderConfig(
                provider_address=provider_addr,
                chain_id=DEVNET_CHAIN_ID,
                contract_address=channel_contract.address,
                model_id=model_id,
                rates=DEFAULT_RATES,
                min_margin_seconds=30,
                outbox_bearer_token=outbox_token,
            ),
            signer=meter_signer,
            journal=provider_journal,
            backend=backend,
            verifier=verifier,
        )
        provider_server = ProviderServer(
            ("127.0.0.1", provider_port),
            provider_service,
            tls_enabled=True,
            tls_cert_path=workdir / "provider-cert.pem",
            tls_key_path=workdir / "provider-key.pem",
        )
        provider_thread = threading.Thread(
            target=provider_server.serve_forever,
            name="timp-devnet-provider",
            daemon=True,
        )
        provider_thread.start()

        # 4. Enroll provider TLS SPKI pin in BuyerWallet and open channel on Anvil.
        buyer_wallet = BuyerWallet(
            workdir / "buyer.db",
            buyer_sk,
            buyer_reader_sk,
            allow_insecure_http=False,
            allow_unverified_dev_attestation=True,
        )
        spki_pin, _attest_report = buyer_wallet.enroll_provider_tls_pin(
            provider_server.base_url,
            expected_meter_addr=meter_signer.address,
            allow_unverified_dev_attestation=True,
        )
        if provider_server.tls_pubkey_sha256 != spki_pin:
            raise RuntimeError("enrolled SPKI pin does not match ProviderServer TLS SPKI")

        latest_ts = int(w3.eth.get_block("latest")["timestamp"])
        deadline = max(int(time.time()), latest_ts) + DEFAULT_CHANNEL_TTL_SECONDS
        channel_id = buyer_wallet.open_channel(
            w3,
            channel_contract.address,
            provider_server.base_url,
            provider_addr,
            meter_signer.address,
            DEFAULT_RATES,
            deposit,
            deadline,
            model=model_id,
            token_address=usdc.address,
        )
        # Mine 1 confirmation block so Web3ChannelVerifier(confirmations=1) sees the channel.
        w3.provider.make_request("evm_mine", [])

        # 5. Start OpenAI-compatible BuyerProxyServer (SPKI-pinned HTTPS + background reconciliation).
        buyer_proxy = BuyerProxyServer(
            ("127.0.0.1", proxy_port),
            buyer_wallet,
            DEVNET_API_KEY,
            default_max_tokens=256,
            voucher_ttl=600,
            allow_insecure_http=False,
            allow_unverified_dev_attestation=True,
            reconcile_rpc=rpc_url,
            reconcile_chain_id=DEVNET_CHAIN_ID,
            reconcile_interval=max(5.0, keeper_interval * 2.0),
            reconcile_confirmations=1,
            reconcile_on_startup=True,
        )
        buyer_proxy.start_background()

        # 6. Build KeeperService bound to the devnet provider's TLS pin, auth header, and identity.
        keeper_w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 15}))
        keeper_contract = keeper_w3.eth.contract(
            address=channel_contract.address,
            abi=delivery_abi,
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
                provider_server.base_url: spki_pin,
            },
            confirmations=1,
            quarantine_path=workdir / "keeper-quarantine.json",
        )

        return DevnetStack(
            temp_dir=temp_dir,
            workdir=workdir,
            anvil_proc=anvil_proc,
            w3=w3,
            rpc_url=rpc_url,
            chain_id=DEVNET_CHAIN_ID,
            usdc_address=usdc.address,
            delivery_channel_address=channel_contract.address,
            delivery_abi=delivery_abi,
            deployer_address=deployer,
            buyer_address=buyer_addr,
            buyer_sk=buyer_sk,
            buyer_reader_sk=buyer_reader_sk,
            provider_address=provider_addr,
            meter_address=meter_signer.address,
            keeper_address=keeper_addr,
            model_id=model_id,
            deposit=deposit,
            deadline=deadline,
            channel_id=channel_id,
            spki_pin=spki_pin,
            outbox_token=outbox_token,
            proxy_api_key=DEVNET_API_KEY,
            provider_journal=provider_journal,
            provider_server=provider_server,
            provider_thread=provider_thread,
            buyer_wallet=buyer_wallet,
            buyer_proxy=buyer_proxy,
            keeper=keeper,
        )
    except BaseException:
        if buyer_proxy is not None:
            try:
                buyer_proxy.stop()
            except Exception:
                pass
        if provider_server is not None:
            try:
                provider_server.shutdown()
                provider_server.server_close()
            except Exception:
                pass
        if provider_thread is not None:
            provider_thread.join(timeout=5.0)
        if buyer_wallet is not None:
            try:
                buyer_wallet.close()
            except Exception:
                pass
        if provider_journal is not None:
            try:
                provider_journal.close()
            except Exception:
                pass
        if anvil_proc is not None:
            try:
                _stop_anvil(anvil_proc)
            except Exception:
                pass
        temp_dir.cleanup()
        raise


def _recovered_matches_http(http_content: str, recovered_plaintext: bytes) -> bool:
    recovered_json = json.loads(recovered_plaintext.decode("utf-8"))
    if "statement" in recovered_json:  # signed execution evidence
        recovered_json = recovered_json["statement"]["result"]
    if http_content == recovered_json.get("content"):
        return True
    try:
        return json.loads(http_content) == recovered_json
    except json.JSONDecodeError:
        return False


def run_smoke_test(stack: DevnetStack) -> dict[str, Any]:
    """Execute live E2E self-test against the running devnet stack and return a JSON report."""
    completions_url = f"{stack.buyer_proxy.base_url}/v1/chat/completions"
    channel_hex = "0x" + stack.channel_id.hex()
    block_before_inference = int(stack.w3.eth.block_number)

    prompts = [
        "Explain TIMP v1 off-chain inference channels in one sentence.",
        "Describe how DeliveryChannel RecoveryData enables trustless decryption.",
    ]
    idem_keys = [
        f"devnet-smoke-1-{secrets.token_hex(6)}",
        f"devnet-smoke-2-{secrets.token_hex(6)}",
    ]

    observed: list[dict[str, Any]] = []
    first_payload: dict[str, Any] | None = None

    for idx, (prompt, idem_key) in enumerate(zip(prompts, idem_keys, strict=True)):
        payload = {
            "model": stack.model_id,
            "messages": [{"role": "user", "content": prompt}],
            "max_completion_tokens": 32,
            "temperature": 0,
        }
        if idx == 0:
            first_payload = payload

        status, headers, body = _http_post_json(
            completions_url,
            payload,
            bearer=stack.proxy_api_key,
            idempotency_key=idem_key,
        )
        if status != 200:
            raise AssertionError(f"request {idx + 1} returned HTTP {status}")
        if body.get("object") != "chat.completion":
            raise AssertionError(f"unexpected response object: {body.get('object')!r}")
        if headers.get("x-timp-channel") != channel_hex:
            raise AssertionError(
                f"channel header mismatch: expected {channel_hex}, got {headers.get('x-timp-channel')!r}"
            )
        job_hex = headers["x-timp-job"]
        job_bytes = bytes.fromhex(job_hex[2:] if job_hex.startswith("0x") else job_hex)
        charge = int(headers["x-timp-charge"])
        if charge <= 0:
            raise AssertionError(f"expected positive micro-USDC charge, got {charge}")
        content = body["choices"][0]["message"]["content"]
        observed.append(
            {
                "idempotency_key": idem_key,
                "job_hex": job_hex,
                "job_bytes": job_bytes,
                "charge_micro_usdc": charge,
                "content": content,
            }
        )

    # Verify ZERO pre-settlement on-chain block delta on the inference hot path.
    block_after_inference = int(stack.w3.eth.block_number)
    pre_settlement_block_delta = block_after_inference - block_before_inference
    if pre_settlement_block_delta != 0:
        raise AssertionError(
            f"expected 0 pre-settlement block delta, observed {pre_settlement_block_delta}"
        )

    # Verify idempotent retry returns cached response with no double-charge or duplicate job.
    assert first_payload is not None
    retry_status, retry_headers, retry_body = _http_post_json(
        completions_url,
        first_payload,
        bearer=stack.proxy_api_key,
        idempotency_key=idem_keys[0],
    )
    if retry_status != 200:
        raise AssertionError(f"idempotent retry returned HTTP {retry_status}")
    if retry_headers.get("x-timp-job") != observed[0]["job_hex"]:
        raise AssertionError("idempotent retry returned a different job ID")
    if int(retry_headers["x-timp-charge"]) != observed[0]["charge_micro_usdc"]:
        raise AssertionError("idempotent retry returned a different charge")
    if retry_body["choices"][0]["message"]["content"] != observed[0]["content"]:
        raise AssertionError("idempotent retry content did not match cached response")
    if int(stack.w3.eth.block_number) != block_before_inference:
        raise AssertionError("idempotent retry unexpectedly mutated chain block height")
    pending_outbox = stack.provider_journal.get_outbox(include_settled=False)
    if len(pending_outbox) != len(prompts):
        raise AssertionError(
            f"expected {len(prompts)} outbox rows after idempotent retry, got {len(pending_outbox)}"
        )

    # Trigger keeper batch settlement on Anvil.
    settlement_report = stack.keeper.settle_once()
    if settlement_report.settled_count != len(prompts):
        raise AssertionError(
            f"expected {len(prompts)} settled jobs, got {settlement_report.settled_count} "
            f"(skipped={settlement_report.skipped_count}, errors={settlement_report.provider_errors})"
        )
    if settlement_report.skipped_count != 0:
        raise AssertionError(f"unexpected skipped jobs: {settlement_report.skipped}")
    expected_total_charge = sum(int(item["charge_micro_usdc"]) for item in observed)
    if settlement_report.total_amount != expected_total_charge:
        raise AssertionError(
            f"settled total {settlement_report.total_amount} != expected {expected_total_charge}"
        )

    # Mine 1 confirmation block so confirmations=1 finalizes keeper acks and RecoveryReader reads.
    stack.w3.provider.make_request("evm_mine", [])
    finalized_acks = stack.keeper.reconcile_pending()
    if len(finalized_acks) != len(prompts):
        raise AssertionError(
            f"expected {len(prompts)} finalized outbox acknowledgements, got {len(finalized_acks)}"
        )
    remaining_outbox = stack.provider_journal.get_outbox(include_settled=False)
    if remaining_outbox:
        raise AssertionError(f"provider outbox not drained: {len(remaining_outbox)} rows remain")

    # Verify RecoveryReader decrypts both responses identically from on-chain RecoveryData events.
    recovery_reader = RecoveryReader(
        stack.w3,
        stack.delivery_channel_address,
        expected_chain_id=stack.chain_id,
        confirmations=1,
        abi=stack.delivery_abi,
    )
    recovered_entries: list[dict[str, Any]] = []
    for item in observed:
        recovered = recovery_reader.recover(
            stack.channel_id,
            item["job_bytes"],
            stack.buyer_reader_sk,
        )
        if recovered.amount != item["charge_micro_usdc"]:
            raise AssertionError(
                f"recovered amount {recovered.amount} != HTTP charge {item['charge_micro_usdc']}"
            )
        if not _recovered_matches_http(item["content"], recovered.plaintext):
            raise AssertionError(
                f"recovered plaintext did not match HTTP response for job {item['job_hex']}"
            )
        recovered_entries.append(
            {
                "job": item["job_hex"],
                "amount_micro_usdc": recovered.amount,
                "block_number": recovered.block_number,
                "tx_hash": "0x" + recovered.tx_hash.hex(),
                "plaintext_match": True,
            }
        )

    all_recovered = recovery_reader.recover_channel(stack.channel_id, stack.buyer_reader_sk)
    if len(all_recovered) != len(prompts):
        raise AssertionError(
            f"recover_channel returned {len(all_recovered)} deliveries, expected {len(prompts)}"
        )

    return {
        "status": "ok",
        "chain_id": stack.chain_id,
        "model_id": stack.model_id,
        "endpoints": {
            "anvil_rpc": stack.rpc_url,
            "provider_https": stack.provider_server.base_url,
            "buyer_proxy": stack.buyer_proxy.base_url,
        },
        "contracts": {
            "mock_usdc": stack.usdc_address,
            "delivery_channel": stack.delivery_channel_address,
        },
        "channel_id": channel_hex,
        "provider_tls_spki_sha256": "0x" + stack.spki_pin.hex(),
        "pre_settlement_block_delta": pre_settlement_block_delta,
        "requests": [
            {
                "idempotency_key": item["idempotency_key"],
                "job": item["job_hex"],
                "charge_micro_usdc": item["charge_micro_usdc"],
            }
            for item in observed
        ],
        "idempotent_retry": {
            "verified": True,
            "idempotency_key": idem_keys[0],
            "job": retry_headers["x-timp-job"],
            "charge_micro_usdc": int(retry_headers["x-timp-charge"]),
            "outbox_count_before_settlement": len(pending_outbox),
        },
        "settlement": {
            "tx_hashes": ["0x" + h.hex() for h in settlement_report.tx_hashes],
            "settled_count": settlement_report.settled_count,
            "skipped_count": settlement_report.skipped_count,
            "total_charge_micro_usdc": settlement_report.total_amount,
            "acknowledged_count": len(finalized_acks),
            "outbox_remaining": len(remaining_outbox),
        },
        "recovery": {
            "recovered_count": len(all_recovered),
            "all_plaintexts_identical": True,
            "deliveries": recovered_entries,
        },
    }


def _print_banner(stack: DevnetStack, *, keeper_interval: float, upstream_url: str | None) -> None:
    channel_hex = "0x" + stack.channel_id.hex()
    spki_hex = "0x" + stack.spki_pin.hex()
    usdc_human = stack.deposit / 1_000_000
    backend_desc = f"OpenAICompatBackend ({upstream_url})" if upstream_url else "DeterministicDevBackend"
    proxy_url = stack.buyer_proxy.base_url

    banner = f"""
========================================================================
  TIMP v1 Local Devnet — Ready
========================================================================
  Endpoints
    Anvil RPC (chain {stack.chain_id}):  {stack.rpc_url}
    Provider HTTPS (TLS):     {stack.provider_server.base_url}
    Buyer OpenAI Proxy:       {proxy_url}

  Contracts & Channel
    MockUSDC:                 {stack.usdc_address}
    DeliveryChannel:          {stack.delivery_channel_address}
    Channel ID:               {channel_hex}
    Funded Deposit:           {stack.deposit} micro-USDC ({usdc_human:.2f} USDC)
    Model ID:                 {stack.model_id}
    Backend:                  {backend_desc}

  Identities & Security
    Buyer Address:            {stack.buyer_address}
    Provider Address:         {stack.provider_address}
    Meter Enclave Address:    {stack.meter_address}
    Keeper Address:           {stack.keeper_address}
    Provider TLS SPKI Pin:    {spki_hex}
    Proxy Bearer Token:       {stack.proxy_api_key}
    Keeper Poll Interval:     {keeper_interval:.1f}s

  Ready-to-paste curl commands
    # 1. List available models
    curl -s {proxy_url}/v1/models \\
      -H "Authorization: Bearer {stack.proxy_api_key}" | jq .

    # 2. Send an off-chain TIMP inference request (0 on-chain tx on hot path)
    curl -s -D - {proxy_url}/v1/chat/completions \\
      -H "Authorization: Bearer {stack.proxy_api_key}" \\
      -H "Content-Type: application/json" \\
      -H "Idempotency-Key: devnet-demo-001" \\
      -d '{{
        "model": "{stack.model_id}",
        "messages": [{{"role": "user", "content": "Hello TIMP devnet!"}}],
        "max_completion_tokens": 32,
        "temperature": 0
      }}'

    # 3. Check provider health & attestation over HTTPS
    curl -sk {stack.provider_server.base_url}/healthz | jq .

  Press Ctrl+C to stop Anvil and tear down all devnet services cleanly.
========================================================================
"""
    print(banner.strip("\n"), flush=True)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m timp.devnet",
        description="Single-command local TIMP v1 devnet (Anvil + TLS Provider + SPKI-Pinned Proxy + Keeper).",
    )
    parser.add_argument(
        "--anvil-port",
        type=int,
        default=None,
        help="Anvil JSON-RPC port (default: 8545, or 0 for ephemeral in --smoke mode).",
    )
    parser.add_argument(
        "--provider-port",
        type=int,
        default=None,
        help="Provider HTTPS port (default: 8788, or 0 for ephemeral in --smoke mode).",
    )
    parser.add_argument(
        "--proxy-port",
        type=int,
        default=None,
        help="Buyer OpenAI proxy HTTP port (default: 8787, or 0 for ephemeral in --smoke mode).",
    )
    parser.add_argument(
        "--deposit",
        type=int,
        default=DEFAULT_DEPOSIT_MICRO_USDC,
        help="Initial channel deposit in micro-USDC (default: 1000000 = 1.00 USDC).",
    )
    parser.add_argument(
        "--keeper-interval",
        type=float,
        default=3.0,
        help="Keeper outbox polling interval in seconds (default: 3.0).",
    )
    parser.add_argument(
        "--upstream-url",
        type=str,
        default=None,
        help="Optional OpenAI-compatible upstream URL (e.g. vLLM, SGLang, or https://openrouter.ai/api/v1).",
    )
    parser.add_argument(
        "--upstream-model",
        type=str,
        default=None,
        help="Optional model name to request from the upstream backend (also used as channel model ID).",
    )
    parser.add_argument(
        "--upstream-api-key",
        type=str,
        default=None,
        help="Optional upstream API key (falls back to TIMP_UPSTREAM_API_KEY env var).",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Run automated live E2E self-test (inference, idempotency, keeper settlement, RecoveryReader), print JSON report, and exit.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    anvil_port = (0 if args.smoke else 8545) if args.anvil_port is None else args.anvil_port
    provider_port = (0 if args.smoke else 8788) if args.provider_port is None else args.provider_port
    proxy_port = (0 if args.smoke else 8787) if args.proxy_port is None else args.proxy_port
    upstream_api_key = args.upstream_api_key or os.environ.get("TIMP_UPSTREAM_API_KEY")

    with launch_devnet(
        anvil_port=anvil_port,
        provider_port=provider_port,
        proxy_port=proxy_port,
        deposit=args.deposit,
        keeper_interval=args.keeper_interval,
        upstream_url=args.upstream_url,
        upstream_model=args.upstream_model,
        upstream_api_key=upstream_api_key,
        quiet=args.smoke,
    ) as stack:
        if args.smoke:
            report = run_smoke_test(stack)
            print(json.dumps(report, indent=2), flush=True)
            return 0

        stop_event = threading.Event()

        def _handle_signal(_signum: int, _frame: Any) -> None:
            stop_event.set()

        prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
        prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)
        try:
            stack.start_keeper_background(args.keeper_interval)
            _print_banner(stack, keeper_interval=args.keeper_interval, upstream_url=args.upstream_url)
            while not stop_event.is_set():
                stop_event.wait(0.5)
            print("\n[devnet] Shutting down TIMP devnet...", file=sys.stderr, flush=True)
        finally:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
