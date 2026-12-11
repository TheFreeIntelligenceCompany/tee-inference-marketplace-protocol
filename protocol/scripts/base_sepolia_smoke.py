#!/usr/bin/env python3
"""Live EVM end-to-end smoke test & Spike 2 L1+L2 gas calibration runner.

Works against both Base Sepolia (chain ID 84532) and local Anvil (chain ID 31337).

Flow:
  1. Chain ID & preflight check: enforces `--expected-chain-id` (default 84532)
     before any transaction, then verifies buyer USDC >= deposit and
     buyer/keeper ETH > 0 (fails fast with faucet instructions if unfunded).
  2. Persists recovery state (`buyer.db`, `reader.key`, `provider.db`,
     `keeper-tx-state.json`) in `--state-dir` (or a retained `mkdtemp` dir),
     launches a local TLS-enabled ProviderServer (allow_unverified_dev_attestation=True
     for pre-CVM testnet smoke), opens & funds a DeliveryChannel on-chain via
     BuyerWallet.open_channel(...), and starts BuyerProxyServer + KeeperService.
  3. Sends `--num-requests` (1..8) OpenAI `/v1/chat/completions` requests with
     `Idempotency-Key`, verifies zero buyer/keeper on-chain writes on the hot
     path, and verifies an idempotent retry returns the cached response without
     double-charging or duplicating outbox rows.
  4. Runs `KeeperService.settle_once()` to settle all jobs in a single
     `settleMany` batch and waits for confirmations to drain the provider outbox.
  5. Runs `RecoveryReader` to decrypt every settled job from canonical
     `RecoveryData` events and asserts byte-for-byte equality with HTTP responses.
  6. Extracts exact L2 + OP-Stack L1 gas metrics from the `settleMany` receipt
     and prints (and optionally saves via `--out`) a clean JSON calibration report.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

# Allow invoking directly from repo root or protocol/ without installing editable package.
_PROTOCOL_ROOT = Path(__file__).resolve().parents[1]
if str(_PROTOCOL_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROTOCOL_ROOT))

from coincurve import PrivateKey as SigningKey
from eth_utils import to_checksum_address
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
from timp.recovery import DELIVERY_CHANNEL_ABI, ERC20_ABI, RecoveryReader
from timp.wire import address_from_privkey

BASE_SEPOLIA_CHAIN_ID = 84532
BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
DEFAULT_MODEL_ID = "timp-smoke-v1"
DEFAULT_RATES: tuple[int, int, int, int] = (300_000, 60_000, 1_200_000, 1_200_000)
DEFAULT_DEPOSIT_MICRO_USDC = 10_000  # $0.01 USDC
DEFAULT_CHANNEL_TTL_SECONDS = 86_400

SMOKE_PROMPTS: tuple[str, ...] = (
    "Explain TIMP v1 off-chain inference channels in one sentence.",
    "Describe how DeliveryChannel RecoveryData enables trustless decryption.",
    "Summarize why settleMany batches up to eight inference receipts per transaction.",
    "Explain how XChaCha20-Poly1305 and SealedBox protect buyer-bound inference outputs.",
    "Describe the role of Idempotency-Key retries in preventing double charges.",
    "Explain why EIP-712 domain separation binds vouchers and receipts to one chain.",
    "Describe how the provider admission journal prevents channel oversubscription.",
    "Explain how confirmation depth protects keeper reconciliation against L2 reorgs.",
)


def _parse_privkey_bytes(raw: str, label: str) -> bytes:
    cleaned = raw.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    try:
        key_bytes = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"{label} is not valid hex") from exc
    if len(key_bytes) != 32:
        raise ValueError(f"{label} must be exactly 32 bytes (64 hex chars)")
    return key_bytes


def _load_secret(
    file_path: str | None,
    env_names: Sequence[str],
    label: str,
    *,
    file_flag: str,
    required: bool = False,
) -> str | None:
    if file_path:
        path = Path(file_path).expanduser()
        try:
            content = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SystemExit(f"Failed to read {label} from {file_flag} ({path}): {exc}") from exc
        if not content:
            raise SystemExit(f"{label} file is empty: {path}")
        return content
    for env_name in env_names:
        val = os.environ.get(env_name)
        if val and val.strip():
            return val.strip()
    if required:
        envs = " or ".join(env_names)
        raise SystemExit(f"{label} is required: set {envs} or pass {file_flag}")
    return None


def _load_or_create_reader_key(path: Path) -> X25519PrivateKey:
    if path.exists():
        raw = path.read_text(encoding="utf-8")
        return X25519PrivateKey(_parse_privkey_bytes(raw, str(path)))
    path.parent.mkdir(parents=True, exist_ok=True)
    sk = X25519PrivateKey.generate()
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(bytes(sk).hex() + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.unlink(str(path))
        except OSError:
            pass
        raise
    return sk


def _parse_optional_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, (bytes, bytearray)):
        return int.from_bytes(value, "big")
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        return int(s, 16) if s.startswith(("0x", "0X")) else int(s)
    return None


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    *,
    bearer: str,
    idempotency_key: str | None = None,
    timeout: float = 60.0,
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
    try:
        with urlopen(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            data = json.loads(resp.read().decode("utf-8"))
            return int(resp.status), resp_headers, data
    except HTTPError as exc:
        err_body = exc.read().decode("utf-8", "replace")
        raise RuntimeError(f"HTTP {exc.code} from {url}: {err_body}") from exc


def _recovered_matches_http(http_content: str, recovered_plaintext: bytes) -> bool:
    recovered_json = json.loads(recovered_plaintext.decode("utf-8"))
    if http_content == recovered_json.get("content"):
        return True
    try:
        return json.loads(http_content) == recovered_json
    except json.JSONDecodeError:
        return False


def _wait_for_confirmations(
    w3: Web3,
    target_block: int,
    *,
    chain_id: int,
    timeout_sec: float = 120.0,
) -> int:
    head = int(w3.eth.block_number)
    if head >= target_block:
        return head

    # On local Anvil/Hardhat chains, mine the required blocks directly.
    if chain_id in (31337, 1337):
        while head < target_block:
            w3.provider.make_request("evm_mine", [])
            head = int(w3.eth.block_number)
        return head

    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        head = int(w3.eth.block_number)
        if head >= target_block:
            return head
        time.sleep(1.0)
    raise TimeoutError(
        f"Timed out waiting for block {target_block} (current head: {head})"
    )


def _fetch_raw_receipt(w3: Web3, tx_hash_hex: str) -> dict[str, Any]:
    """Fetch raw JSON-RPC receipt so OP-Stack fields like l1Fee are preserved."""
    try:
        resp = w3.provider.make_request("eth_getTransactionReceipt", [tx_hash_hex])
        if isinstance(resp, dict) and isinstance(resp.get("result"), dict):
            return resp["result"]
    except Exception:
        pass
    return {}


def _extract_gas_metrics(
    w3: Web3,
    tx_hashes: Sequence[bytes],
    *,
    settled_count: int,
) -> dict[str, Any]:
    tx_metrics: list[dict[str, Any]] = []
    total_gas_used = 0
    total_l2_fee_wei = 0
    total_l1_fee_wei = 0
    any_l1_fee = False
    weighted_gas_price_num = 0

    for tx_hash_bytes in tx_hashes:
        tx_hash_hex = "0x" + tx_hash_bytes.hex()
        receipt = w3.eth.get_transaction_receipt(tx_hash_bytes)
        raw_receipt = _fetch_raw_receipt(w3, tx_hash_hex)

        gas_used = int(receipt["gasUsed"])
        effective_gas_price_wei = (
            _parse_optional_int(receipt.get("effectiveGasPrice"))
            or _parse_optional_int(raw_receipt.get("effectiveGasPrice"))
            or 0
        )
        l1_fee_wei = _parse_optional_int(receipt.get("l1Fee"))
        if l1_fee_wei is None:
            l1_fee_wei = _parse_optional_int(raw_receipt.get("l1Fee"))
        l1_gas_used = _parse_optional_int(receipt.get("l1GasUsed"))
        if l1_gas_used is None:
            l1_gas_used = _parse_optional_int(raw_receipt.get("l1GasUsed"))
        l1_gas_price_wei = _parse_optional_int(receipt.get("l1GasPrice"))
        if l1_gas_price_wei is None:
            l1_gas_price_wei = _parse_optional_int(raw_receipt.get("l1GasPrice"))

        l2_fee_wei = gas_used * effective_gas_price_wei
        tx_total_fee_wei = l2_fee_wei + (l1_fee_wei or 0)

        total_gas_used += gas_used
        total_l2_fee_wei += l2_fee_wei
        weighted_gas_price_num += gas_used * effective_gas_price_wei
        if l1_fee_wei is not None:
            any_l1_fee = True
            total_l1_fee_wei += l1_fee_wei

        tx_metrics.append(
            {
                "tx_hash": tx_hash_hex,
                "block_number": int(receipt["blockNumber"]),
                "gas_used": gas_used,
                "effective_gas_price_wei": effective_gas_price_wei,
                "l1_fee_wei": l1_fee_wei,
                "l1_gas_used": l1_gas_used,
                "l1_gas_price_wei": l1_gas_price_wei,
                "total_l2_fee_wei": l2_fee_wei,
                "total_fee_wei": tx_total_fee_wei,
                "total_fee_eth": tx_total_fee_wei / 1e18,
            }
        )

    effective_gas_price_avg = (
        weighted_gas_price_num // total_gas_used if total_gas_used > 0 else 0
    )
    total_fee_wei = total_l2_fee_wei + (total_l1_fee_wei if any_l1_fee else 0)
    total_fee_eth = total_fee_wei / 1e18
    gas_per_job = round(total_gas_used / settled_count, 2) if settled_count > 0 else 0.0

    return {
        "batch_tx_count": len(tx_metrics),
        "settled_jobs": settled_count,
        "gas_used": total_gas_used,
        "gas_per_job": gas_per_job,
        "effective_gas_price_wei": effective_gas_price_avg,
        "l1_fee_wei": total_l1_fee_wei if any_l1_fee else None,
        "total_l2_fee_wei": total_l2_fee_wei,
        "total_fee_wei": total_fee_wei,
        "total_fee_eth": total_fee_eth,
        "total_fee_eth_per_job": (
            total_fee_eth / settled_count if settled_count > 0 else 0.0
        ),
        "transactions": tx_metrics,
    }


def _preflight_balances(
    w3: Web3,
    *,
    chain_id: int,
    token_address: str,
    buyer_addr: str,
    keeper_addr: str,
    deposit: int,
) -> dict[str, int]:
    token_contract = w3.eth.contract(address=token_address, abi=ERC20_ABI)
    buyer_usdc = int(token_contract.functions.balanceOf(buyer_addr).call())
    buyer_eth = int(w3.eth.get_balance(buyer_addr))
    keeper_eth = int(w3.eth.get_balance(keeper_addr))

    problems: list[str] = []
    if buyer_usdc < deposit:
        problems.append(
            f"Buyer {buyer_addr} USDC balance is {buyer_usdc} micro-USDC "
            f"({buyer_usdc / 1e6:.6f} USDC), need at least {deposit} micro-USDC "
            f"({deposit / 1e6:.6f} USDC) on token {token_address}."
        )
    if buyer_eth <= 0:
        problems.append(
            f"Buyer {buyer_addr} has 0 ETH for approve() and open() gas."
        )
    if keeper_eth <= 0:
        problems.append(
            f"Keeper {keeper_addr} has 0 ETH for settleMany() gas."
        )

    if problems:
        lines = ["Preflight balance check failed:"]
        lines.extend(f"  - {p}" for p in problems)
        if chain_id == BASE_SEPOLIA_CHAIN_ID:
            lines.extend(
                [
                    "",
                    "Base Sepolia faucet instructions:",
                    "  1. Base Sepolia ETH (for gas):",
                    "     - Coinbase CDP Faucet: https://portal.cdp.coinbase.com/products/faucet",
                    "     - Alchemy Faucet:      https://www.alchemy.com/faucets/base-sepolia",
                    "     - QuickNode Faucet:    https://faucet.quicknode.com/base/sepolia",
                    f"  2. Circle Testnet USDC ({BASE_SEPOLIA_USDC}):",
                    "     - Circle Faucet:       https://faucet.circle.com (select Base Sepolia)",
                ]
            )
        raise SystemExit("\n".join(lines))

    return {
        "buyer_usdc_micro": buyer_usdc,
        "buyer_eth_wei": buyer_eth,
        "keeper_eth_wei": keeper_eth,
    }


def run_smoke(args: argparse.Namespace) -> dict[str, Any]:
    if not (1 <= args.num_requests <= 8):
        raise SystemExit("--num-requests must be between 1 and 8 (settleMany batch limit)")
    if args.deposit <= 0:
        raise SystemExit("--deposit must be a positive integer (micro-USDC)")
    if args.confirmations < 0:
        raise SystemExit("--confirmations must be >= 0")
    if args.expected_chain_id <= 0:
        raise SystemExit("--expected-chain-id must be a positive integer")

    buyer_key_raw = _load_secret(
        args.buyer_key_file,
        ("BUYER_PRIVATE_KEY", "PRIVATE_KEY"),
        "Buyer private key",
        file_flag="--buyer-key-file",
        required=True,
    )
    assert buyer_key_raw is not None
    provider_key_raw = _load_secret(
        args.provider_key_file,
        ("PROVIDER_PRIVATE_KEY",),
        "Provider private key",
        file_flag="--provider-key-file",
        required=False,
    )
    keeper_key_raw = _load_secret(
        args.keeper_key_file,
        ("KEEPER_PRIVATE_KEY",),
        "Keeper private key",
        file_flag="--keeper-key-file",
        required=False,
    )
    upstream_api_key = _load_secret(
        args.upstream_api_key_file,
        ("TIMP_UPSTREAM_API_KEY",),
        "Upstream API key",
        file_flag="--upstream-api-key-file",
        required=False,
    )

    buyer_key_bytes = _parse_privkey_bytes(buyer_key_raw, "BUYER_PRIVATE_KEY")
    provider_key_bytes = (
        _parse_privkey_bytes(provider_key_raw, "PROVIDER_PRIVATE_KEY")
        if provider_key_raw
        else buyer_key_bytes
    )
    keeper_key_bytes = (
        _parse_privkey_bytes(keeper_key_raw, "KEEPER_PRIVATE_KEY")
        if keeper_key_raw
        else provider_key_bytes
    )

    buyer_sk = SigningKey(buyer_key_bytes)
    buyer_addr = address_from_privkey(buyer_sk)
    provider_addr = address_from_privkey(SigningKey(provider_key_bytes))
    keeper_addr = address_from_privkey(SigningKey(keeper_key_bytes))

    w3 = Web3(Web3.HTTPProvider(args.rpc_url, request_kwargs={"timeout": 30}))
    if not w3.is_connected():
        raise SystemExit(f"Failed to connect to RPC: {args.rpc_url}")

    chain_id = int(w3.eth.chain_id)
    if chain_id != args.expected_chain_id:
        raise SystemExit(
            f"Chain ID mismatch: RPC returned {chain_id}, expected {args.expected_chain_id}. "
            f"Pass --expected-chain-id {chain_id} if this target network is intentional "
            f"(e.g. --expected-chain-id 31337 for local Anvil)."
        )

    contract_addr = to_checksum_address(args.contract)
    channel_contract = w3.eth.contract(address=contract_addr, abi=DELIVERY_CHANNEL_ABI)
    token_addr = (
        to_checksum_address(args.token)
        if args.token
        else to_checksum_address(channel_contract.functions.token().call())
    )

    print(
        f"[smoke] Connected to chain_id={chain_id} contract={contract_addr} token={token_addr}",
        file=sys.stderr,
    )
    print(
        f"[smoke] Accounts: buyer={buyer_addr} provider={provider_addr} keeper={keeper_addr}",
        file=sys.stderr,
    )

    # Step 1: Preflight ETH & USDC balance verification.
    balances = _preflight_balances(
        w3,
        chain_id=chain_id,
        token_address=token_addr,
        buyer_addr=buyer_addr,
        keeper_addr=keeper_addr,
        deposit=args.deposit,
    )

    if args.state_dir:
        workdir = Path(args.state_dir).expanduser().resolve()
        workdir.mkdir(parents=True, exist_ok=True)
        auto_created_state_dir = False
    else:
        workdir = Path(tempfile.mkdtemp(prefix="timp_base_sepolia_smoke_")).resolve()
        auto_created_state_dir = True

    print(f"[smoke] State directory: {workdir}", file=sys.stderr)

    provider_journal: AdmissionJournal | None = None
    provider_server: ProviderServer | None = None
    provider_thread: threading.Thread | None = None
    buyer_wallet: BuyerWallet | None = None
    buyer_proxy: BuyerProxyServer | None = None
    run_succeeded = False

    try:
        # Step 2: Start local TLS ProviderServer, open & fund channel, start BuyerProxyServer + KeeperService.
        model_id = args.upstream_model or DEFAULT_MODEL_ID
        backend: InferenceBackend
        if args.upstream_url:
            backend = OpenAICompatBackend(
                args.upstream_url,
                upstream_model=args.upstream_model or model_id,
                api_key=upstream_api_key,
            )
        else:
            backend = DeterministicDevBackend(model_id=model_id, reasoning_ratio=0.2)

        meter_signer = LocalDevSigner(model_id=model_id)
        provider_journal = AdmissionJournal(workdir / "provider.db")
        provider_w3 = Web3(Web3.HTTPProvider(args.rpc_url, request_kwargs={"timeout": 30}))
        verifier_confirmations = max(1, int(args.confirmations))
        verifier = Web3ChannelVerifier(
            provider_w3,
            contract_addr,
            confirmations=verifier_confirmations,
        )
        outbox_token = "timp-smoke-outbox-" + secrets.token_hex(12)
        proxy_api_key = "timp-smoke-proxy-" + secrets.token_hex(12)

        provider_service = ProviderService(
            ProviderConfig(
                provider_address=provider_addr,
                chain_id=chain_id,
                contract_address=contract_addr,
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
            ("127.0.0.1", 0),
            provider_service,
            tls_enabled=True,
            tls_cert_path=workdir / "provider-cert.pem",
            tls_key_path=workdir / "provider-key.pem",
        )
        provider_thread = threading.Thread(
            target=provider_server.serve_forever,
            name="timp-smoke-provider",
            daemon=True,
        )
        provider_thread.start()

        reader_key_path = workdir / "reader.key"
        buyer_reader_sk = _load_or_create_reader_key(reader_key_path)
        buyer_wallet = BuyerWallet(
            workdir / "buyer.db",
            buyer_sk,
            buyer_reader_sk,
            allow_insecure_http=False,
            allow_unverified_dev_attestation=True,
        )
        spki_pin = provider_server.tls_pubkey_sha256
        if spki_pin is None:
            raise RuntimeError("ProviderServer did not expose TLS SPKI SHA-256 pin")

        open_from_block = int(w3.eth.block_number)
        latest_ts = int(w3.eth.get_block("latest")["timestamp"])
        deadline = max(int(time.time()), latest_ts) + DEFAULT_CHANNEL_TTL_SECONDS

        print(
            f"[smoke] Opening channel (deposit={args.deposit} micro-USDC, confirmations={args.confirmations})...",
            file=sys.stderr,
        )
        channel_id = buyer_wallet.open_channel(
            w3,
            contract_addr,
            provider_server.base_url,
            provider_addr,
            meter_signer.address,
            DEFAULT_RATES,
            args.deposit,
            deadline,
            model=model_id,
            token_address=token_addr,
            confirmations=args.confirmations,
        )
        channel_hex = "0x" + channel_id.hex()
        print(f"[smoke] Channel opened: {channel_hex}", file=sys.stderr)
        if args.confirmations == 0 and chain_id in (31337, 1337):
            _wait_for_confirmations(
                w3,
                int(w3.eth.block_number) + verifier_confirmations,
                chain_id=chain_id,
            )

        buyer_proxy = BuyerProxyServer(
            ("127.0.0.1", 0),
            buyer_wallet,
            proxy_api_key,
            default_max_tokens=64,
            voucher_ttl=600,
            allow_insecure_http=False,
            allow_unverified_dev_attestation=True,
            reconcile_rpc=args.rpc_url,
            reconcile_chain_id=chain_id,
            reconcile_interval=300.0,
            reconcile_confirmations=args.confirmations,
            reconcile_on_startup=False,
        )
        buyer_proxy.start_background()

        keeper_w3 = Web3(Web3.HTTPProvider(args.rpc_url, request_kwargs={"timeout": 30}))
        keeper_contract = keeper_w3.eth.contract(
            address=contract_addr,
            abi=DELIVERY_CHANNEL_ABI,
        )
        keeper = KeeperService(
            keeper_w3,
            keeper_contract,
            sender=keeper_addr,
            private_key=keeper_key_bytes,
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
            confirmations=verifier_confirmations,
            quarantine_path=workdir / "keeper-quarantine.json",
            tx_state_path=workdir / "keeper-tx-state.json",
        )

        # Step 3: Send num_requests OpenAI /v1/chat/completions requests + idempotent retry.
        completions_url = f"{buyer_proxy.base_url}/v1/chat/completions"
        block_before_inference = int(w3.eth.block_number)
        buyer_nonce_before = int(w3.eth.get_transaction_count(buyer_addr, "latest"))
        keeper_nonce_before = int(w3.eth.get_transaction_count(keeper_addr, "latest"))

        observed: list[dict[str, Any]] = []
        first_payload: dict[str, Any] | None = None
        first_idem_key: str | None = None

        print(
            f"[smoke] Sending {args.num_requests} off-chain inference request(s)...",
            file=sys.stderr,
        )
        for idx in range(args.num_requests):
            prompt = SMOKE_PROMPTS[idx % len(SMOKE_PROMPTS)]
            idem_key = f"base-sepolia-smoke-{idx + 1}-{secrets.token_hex(6)}"
            payload = {
                "model": model_id,
                "messages": [{"role": "user", "content": prompt}],
                "max_completion_tokens": 32,
                "temperature": 0,
            }
            if idx == 0:
                first_payload = payload
                first_idem_key = idem_key

            status, headers, body = _http_post_json(
                completions_url,
                payload,
                bearer=proxy_api_key,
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

        block_after_inference = int(w3.eth.block_number)
        buyer_nonce_after = int(w3.eth.get_transaction_count(buyer_addr, "latest"))
        keeper_nonce_after = int(w3.eth.get_transaction_count(keeper_addr, "latest"))
        pre_settlement_block_delta = block_after_inference - block_before_inference
        buyer_nonce_delta = buyer_nonce_after - buyer_nonce_before
        keeper_nonce_delta = keeper_nonce_after - keeper_nonce_before

        # On live chains (e.g. Base Sepolia 2s blocks), block height may advance independently,
        # so zero hot-path writes is proven by buyer_nonce_delta == 0 and keeper_nonce_delta == 0
        # (and on local Anvil, pre_settlement_block_delta is also 0).
        if buyer_nonce_delta != 0:
            raise AssertionError(
                f"expected 0 buyer on-chain tx during inference hot path, got nonce delta {buyer_nonce_delta}"
            )
        if keeper_nonce_delta != 0:
            raise AssertionError(
                f"expected 0 keeper on-chain tx during inference hot path, got nonce delta {keeper_nonce_delta}"
            )
        if chain_id in (31337, 1337) and pre_settlement_block_delta != 0:
            raise AssertionError(
                f"expected 0 pre-settlement block delta on local chain, observed {pre_settlement_block_delta}"
            )

        # Verify idempotent retry returns cached response with no double-charge or duplicate job.
        assert first_payload is not None and first_idem_key is not None
        retry_status, retry_headers, retry_body = _http_post_json(
            completions_url,
            first_payload,
            bearer=proxy_api_key,
            idempotency_key=first_idem_key,
        )
        if retry_status != 200:
            raise AssertionError(f"idempotent retry returned HTTP {retry_status}")
        if retry_headers.get("x-timp-job") != observed[0]["job_hex"]:
            raise AssertionError("idempotent retry returned a different job ID")
        if int(retry_headers["x-timp-charge"]) != observed[0]["charge_micro_usdc"]:
            raise AssertionError("idempotent retry returned a different charge")
        if retry_body["choices"][0]["message"]["content"] != observed[0]["content"]:
            raise AssertionError("idempotent retry content did not match cached response")
        if int(w3.eth.get_transaction_count(buyer_addr, "latest")) != buyer_nonce_before:
            raise AssertionError("idempotent retry unexpectedly sent a buyer transaction")

        pending_outbox = provider_journal.get_outbox(include_settled=False)
        if len(pending_outbox) != args.num_requests:
            raise AssertionError(
                f"expected {args.num_requests} outbox rows after idempotent retry, got {len(pending_outbox)}"
            )

        # Step 4: Settle all jobs in one settleMany batch via KeeperService.settle_once().
        print(
            f"[smoke] Running KeeperService.settle_once() for {args.num_requests} job(s)...",
            file=sys.stderr,
        )
        settlement_report = keeper.settle_once()
        if settlement_report.settled_count != args.num_requests:
            raise AssertionError(
                f"expected {args.num_requests} settled jobs, got {settlement_report.settled_count} "
                f"(skipped={settlement_report.skipped_count}, errors={settlement_report.errors}, "
                f"provider_errors={settlement_report.provider_errors})"
            )
        if settlement_report.skipped_count != 0:
            raise AssertionError(f"unexpected skipped jobs: {settlement_report.skipped}")
        if len(settlement_report.tx_hashes) != 1:
            raise AssertionError(
                f"expected 1 settleMany batch tx for {args.num_requests} jobs, "
                f"got {len(settlement_report.tx_hashes)}"
            )
        expected_total_charge = sum(int(item["charge_micro_usdc"]) for item in observed)
        if settlement_report.total_amount != expected_total_charge:
            raise AssertionError(
                f"settled total {settlement_report.total_amount} != expected {expected_total_charge}"
            )

        settle_receipt = w3.eth.get_transaction_receipt(settlement_report.tx_hashes[0])
        settle_block = int(settle_receipt["blockNumber"])
        if verifier_confirmations > 0:
            print(
                f"[smoke] Waiting for {verifier_confirmations} confirmation(s) after block {settle_block}...",
                file=sys.stderr,
            )
            _wait_for_confirmations(
                w3,
                settle_block + verifier_confirmations,
                chain_id=chain_id,
            )

        finalized_acks = keeper.reconcile_pending()
        remaining_outbox = provider_journal.get_outbox(include_settled=False)
        if remaining_outbox:
            raise AssertionError(
                f"provider outbox not drained: {len(remaining_outbox)} rows remain "
                f"(finalized_acks={len(finalized_acks)})"
            )

        # Step 5: Recover and decrypt every settled job from canonical RecoveryData events.
        print("[smoke] Verifying on-chain RecoveryData decryption...", file=sys.stderr)
        recovery_reader = RecoveryReader(
            w3,
            contract_addr,
            expected_chain_id=chain_id,
            confirmations=args.confirmations,
            abi=DELIVERY_CHANNEL_ABI,
        )
        recovered_entries: list[dict[str, Any]] = []
        for item in observed:
            recovered = recovery_reader.recover(
                channel_id,
                item["job_bytes"],
                buyer_reader_sk,
                from_block=open_from_block,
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

        all_recovered = recovery_reader.recover_channel(
            channel_id,
            buyer_reader_sk,
            from_block=open_from_block,
        )
        if len(all_recovered) != args.num_requests:
            raise AssertionError(
                f"recover_channel returned {len(all_recovered)} deliveries, expected {args.num_requests}"
            )

        # Step 6: Extract exact L2 + OP-Stack L1 gas calibration metrics.
        gas_metrics = _extract_gas_metrics(
            w3,
            settlement_report.tx_hashes,
            settled_count=settlement_report.settled_count,
        )

        report: dict[str, Any] = {
            "status": "ok",
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "chain_id": chain_id,
            "state_dir": str(workdir),
            "reader_key_path": str(reader_key_path),
            "model_id": model_id,
            "backend": (
                f"OpenAICompatBackend({args.upstream_url})"
                if args.upstream_url
                else "DeterministicDevBackend"
            ),
            "contracts": {
                "token": token_addr,
                "delivery_channel": contract_addr,
            },
            "accounts": {
                "buyer": buyer_addr,
                "provider": provider_addr,
                "meter": meter_signer.address,
                "keeper": keeper_addr,
            },
            "preflight_balances": balances,
            "channel_id": channel_hex,
            "deposit_micro_usdc": args.deposit,
            "confirmations": args.confirmations,
            "provider_tls_spki_sha256": "0x" + spki_pin.hex(),
            "hot_path": {
                "num_requests": args.num_requests,
                "pre_settlement_block_delta": pre_settlement_block_delta,
                "buyer_nonce_delta": buyer_nonce_delta,
                "keeper_nonce_delta": keeper_nonce_delta,
            },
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
                "idempotency_key": first_idem_key,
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
            "gas_calibration": gas_metrics,
            "recovery": {
                "recovered_count": len(all_recovered),
                "all_plaintexts_identical": True,
                "deliveries": recovered_entries,
            },
        }
        run_succeeded = True
        return report
    finally:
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

        is_local_chain = chain_id in (31337, 1337)
        should_cleanup = (
            bool(args.cleanup_state)
            and auto_created_state_dir
            and run_succeeded
            and is_local_chain
        )
        if should_cleanup:
            shutil.rmtree(workdir, ignore_errors=True)
            print(
                f"[smoke] Cleaned up temporary local state directory: {workdir}",
                file=sys.stderr,
            )
        else:
            if args.cleanup_state and not is_local_chain:
                print(
                    f"[smoke] Ignoring --cleanup-state on non-local chain {chain_id}; "
                    f"preserving state_dir={workdir}",
                    file=sys.stderr,
                )
            else:
                print(
                    f"[smoke] Preserved state directory (buyer DB, reader.key, keeper WAL): {workdir}",
                    file=sys.stderr,
                )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Live EVM E2E smoke test and Spike 2 L1+L2 gas calibration for TIMP v1. "
            "Secrets are read only from environment variables (BUYER_PRIVATE_KEY / PRIVATE_KEY, "
            "PROVIDER_PRIVATE_KEY, KEEPER_PRIVATE_KEY, TIMP_UPSTREAM_API_KEY) or --*-key-file paths."
        ),
    )
    parser.add_argument(
        "--rpc-url",
        default=os.environ.get("BASE_SEPOLIA_RPC"),
        required=not bool(os.environ.get("BASE_SEPOLIA_RPC")),
        help="EVM JSON-RPC URL (or set BASE_SEPOLIA_RPC).",
    )
    parser.add_argument(
        "--expected-chain-id",
        type=int,
        default=BASE_SEPOLIA_CHAIN_ID,
        help=(
            f"Expected EVM chain ID (default: {BASE_SEPOLIA_CHAIN_ID} for Base Sepolia; "
            "pass 31337 for local Anvil). Fails fast on mismatch before funding or sending any tx."
        ),
    )
    parser.add_argument(
        "--contract",
        required=True,
        help="Deployed DeliveryChannel contract address.",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="ERC-20 settlement token address (defaults to contract.token()).",
    )
    parser.add_argument(
        "--buyer-key-file",
        default=None,
        help="Path to file containing buyer EOA private key hex (overrides BUYER_PRIVATE_KEY / PRIVATE_KEY env).",
    )
    parser.add_argument(
        "--provider-key-file",
        default=None,
        help="Path to file containing provider EOA private key hex (overrides PROVIDER_PRIVATE_KEY; defaults to buyer key).",
    )
    parser.add_argument(
        "--keeper-key-file",
        default=None,
        help="Path to file containing keeper EOA private key hex (overrides KEEPER_PRIVATE_KEY; defaults to provider key).",
    )
    parser.add_argument(
        "--num-requests",
        type=int,
        default=2,
        help="Number of inference requests to batch in one settleMany call (1..8, default: 2).",
    )
    parser.add_argument(
        "--deposit",
        type=int,
        default=DEFAULT_DEPOSIT_MICRO_USDC,
        help=f"Channel deposit in micro-USDC (default: {DEFAULT_DEPOSIT_MICRO_USDC} = $0.01).",
    )
    parser.add_argument(
        "--confirmations",
        type=int,
        default=2,
        help="Confirmation depth for channel open, keeper ack, and recovery (default: 2; use 0 for Anvil).",
    )
    parser.add_argument(
        "--state-dir",
        default=None,
        help=(
            "Optional directory for persistent state (buyer.db, reader.key, provider.db, keeper WAL). "
            "If omitted, creates a persistent temporary directory that is retained on exit."
        ),
    )
    parser.add_argument(
        "--cleanup-state",
        action="store_true",
        default=False,
        help=(
            "Delete the auto-created temp state dir after a successful run on local chains (31337/1337) only. "
            "Never deletes state on non-local chains, explicit --state-dir, or failed runs."
        ),
    )
    parser.add_argument(
        "--upstream-url",
        default=None,
        help="Optional OpenAI-compatible upstream URL (defaults to DeterministicDevBackend).",
    )
    parser.add_argument(
        "--upstream-model",
        default=None,
        help="Optional upstream model ID (e.g. deepseek/deepseek-v4.1-flash-1017:tee).",
    )
    parser.add_argument(
        "--upstream-api-key-file",
        default=None,
        help="Optional path to file containing upstream bearer API key (overrides TIMP_UPSTREAM_API_KEY env).",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Optional path to write the JSON calibration report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    report = run_smoke(args)
    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"[smoke] Wrote JSON report to {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
