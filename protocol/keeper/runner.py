"""Always-on TIMP Keeper runner with a public read-only JSON status & metrics API.

Serves the providers of one file (`--providers-config` or `TIMP_PROVIDERS_CONFIG`, as `python -m timp.keeper`
does), or one fixed provider that is described by `TIMP_PROVIDER_URL` and other variables.

Runs `KeeperService.settle_once()` on a configurable poll interval and exposes:
  - GET /healthz     -> liveness check
  - GET /api/status  -> public, secret-free JSON telemetry for dashboards/frontends

Security:
  - NEVER exposes RPC URLs (which may contain API keys), private keys, or outbox tokens.
  - Read-only GET/OPTIONS only, with CORS enabled (`Access-Control-Allow-Origin: *`).
"""

from __future__ import annotations

import argparse
from collections import deque
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import math
import os
import re
import signal
import sys
import threading
import time
from typing import Any
from urllib.parse import urlparse

from pathlib import Path
from eth_account import Account
from web3 import Web3

from timp.alerts import Alerts
from timp.buyer import DELIVERY_CHANNEL_ABI
from timp.keeper import (
    CYCLE_STALL_SEC,
    _clean_token,
    DEFAULT_MAX_PRIORITY_FEE_PER_GAS_WEI,
    KeeperConfig,
    KeeperService,
    KeeperWatch,
    ProvidersConfig,
    _gwei_to_wei,
    _NodeConnection,
    _parse_confirmations,
    _parse_private_key,
    _parse_providers_config,
)


def _env_int(name: str, default: int) -> int:
    value = _env_opt_int(name)
    return default if value is None else value


def _env_float(name: str, default: float) -> float:
    value = _env_opt_float(name)
    return default if value is None else value


def _env_opt_float(name: str) -> float | None:
    raw = os.environ.get(name, "").strip()
    try:
        value = float(raw) if raw else None
    except ValueError:
        value = math.nan
    if value is not None and not math.isfinite(value):
        raise ValueError(f"{name} must be a number")
    return value


def _env_opt_int(name: str) -> int | None:
    raw = os.environ.get(name, "").strip()
    try:
        return int(raw) if raw else None
    except ValueError:
        raise ValueError(f"{name} must be a whole number") from None


_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_BEARER_RE = re.compile(r"(?i)\bbearer\s+\S+")
_HEX_SECRET_RE = re.compile(r"(?:0x)?[0-9a-fA-F]{32,}")


def _redact_error(text: str, *, max_len: int = 200) -> str:
    """Redact URLs, bearer tokens, and long hex secrets before storing or exposing errors."""
    redacted = _URL_RE.sub("[REDACTED_URL]", text)
    redacted = _BEARER_RE.sub("Bearer [REDACTED]", redacted)
    redacted = _HEX_SECRET_RE.sub("[REDACTED_HEX]", redacted)
    return redacted[:max_len]


class _KeeperTelemetry:
    def __init__(
        self,
        *,
        chain_id: int,
        contract_address: str,
        keeper_address: str,
        provider_urls: list[str],
        registry_url: str | None,
        low_gas_threshold_wei: int = 1_000_000_000_000_000,  # 0.001 ETH
    ) -> None:
        self._lock = threading.Lock()
        self.started_at = int(time.time())
        self.chain_id = chain_id
        self.contract_address = contract_address
        self.keeper_address = keeper_address
        self.provider_urls = provider_urls
        self.registry_url = registry_url
        self.low_gas_threshold_wei = low_gas_threshold_wei
        self.keeper_eth_balance_wei: int | None = None
        self.cycles_total = 0
        self.batches_settled = 0
        self.jobs_settled = 0
        self.total_charge_micro_usdc = 0
        self.total_deferred = 0
        self.total_skipped = 0
        self.jobs_refused = 0
        self.last_skip_reason: str | None = None
        self.last_cycle_at: int | None = None
        self.last_error: str | None = None
        self.consecutive_errors = 0
        self.recent_settlements: deque[dict[str, Any]] = deque(maxlen=25)
        self.providers: list[dict[str, Any]] = []
        self.problems: list[str] = []

    def record_balance(self, balance_wei: int | None) -> None:
        with self._lock:
            self.keeper_eth_balance_wei = balance_wei

    def record_watch(self, watch: KeeperWatch) -> None:
        with self._lock:
            self.provider_urls = list(watch.keeper.provider_urls)  # The file can have changed.
            self.keeper_eth_balance_wei = watch.balance_wei
            self.providers = watch.providers
            self.problems = list(watch.problems.values())
            self.jobs_refused = watch.keeper.refused_total

    def record_cycle(self, report: Any, *, web3: Web3 | None = None) -> None:
        now = int(time.time())
        tx_hashes = [
            ("0x" + h.hex()) if isinstance(h, (bytes, bytearray)) else str(h)
            for h in (getattr(report, "tx_hashes", []) or [])
        ]
        delivered_jobs = list(getattr(report, "delivered", []) or [])
        delivered = len(delivered_jobs)
        skipped_jobs = list(getattr(report, "skipped", []) or [])
        skipped_count = len(skipped_jobs)
        deferred = int(getattr(report, "deferred_count", 0) or 0)
        charge = sum(int(getattr(j, "amount", 0) or 0) for j in delivered_jobs)
        errors = list(getattr(report, "errors", []) or [])
        raw_provider_errors = getattr(report, "provider_errors", None) or {}
        if isinstance(raw_provider_errors, dict):
            # This page is public and a provider can choose the text of its error, which is in the log.
            provider_error_msgs = [f"{url}: this provider failed, the log says why" for url in raw_provider_errors]
        else:
            provider_error_msgs = [str(err) for err in raw_provider_errors]
        all_errors = errors + provider_error_msgs

        settlement_entries: list[dict[str, Any]] = []
        for tx_hash in tx_hashes:
            entry: dict[str, Any] = {
                "tx_hash": str(tx_hash),
                "timestamp": now,
                "jobs_in_cycle": delivered,
                "jobs": sum(1 for j in delivered_jobs if "0x" + bytes(j.tx_hash).hex() == tx_hash),
            }
            if web3 is not None:
                try:
                    rcpt = web3.eth.get_transaction_receipt(tx_hash)
                    entry["block_number"] = int(rcpt["blockNumber"])
                    entry["gas_used"] = int(rcpt["gasUsed"])
                    entry["effective_gas_price_wei"] = int(rcpt.get("effectiveGasPrice", 0))
                except Exception:
                    pass
            settlement_entries.append(entry)

        with self._lock:
            self.cycles_total += 1
            self.last_cycle_at = now
            self.batches_settled += len(tx_hashes)
            self.jobs_settled += delivered
            self.total_charge_micro_usdc += charge
            self.total_deferred += deferred
            self.total_skipped += skipped_count
            if skipped_jobs:
                self.last_skip_reason = _redact_error(str(skipped_jobs[-1]))
            if all_errors:
                self.last_error = _redact_error(str(all_errors[-1]))
            else:
                self.last_error = None
            # One provider that fails does not make a keeper unhealthy that still serves others.
            if errors or (provider_error_msgs and len(provider_error_msgs) >= len(self.provider_urls)):
                self.consecutive_errors += 1
            else:
                self.consecutive_errors = 0
            for entry in settlement_entries:
                self.recent_settlements.appendleft(entry)

    def record_error(self, exc: Exception) -> None:
        with self._lock:
            self.cycles_total += 1
            self.last_cycle_at = int(time.time())
            self.last_error = _redact_error(f"{type(exc).__name__}: {exc}")
            self.consecutive_errors += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            now = int(time.time())
            recent = list(self.recent_settlements)
            mined = [r for r in recent if isinstance(r.get("gas_used"), int)]
            jobs = sum(r["jobs"] for r in mined)
            avg_gas_per_job = sum(r["gas_used"] for r in mined) // jobs if jobs else None
            bal_wei = self.keeper_eth_balance_wei
            low_gas = bal_wei is not None and bal_wei < self.low_gas_threshold_wei
            return {
                "status": "ok" if self.last_error is None else "degraded",
                "uptime_seconds": max(0, now - self.started_at),
                "started_at": self.started_at,
                "chain_id": self.chain_id,
                "contract_address": self.contract_address,
                "keeper_address": self.keeper_address,
                "keeper_eth_balance_wei": str(bal_wei) if bal_wei is not None else None,
                "keeper_eth_balance": f"{bal_wei / 1e18:.6f}" if bal_wei is not None else None,
                "low_gas": low_gas,
                "provider_urls": list(self.provider_urls),
                "providers": self.providers,
                "problems": self.problems,
                "registry_url": self.registry_url,
                "metrics": {
                    "cycles_total": self.cycles_total,
                    "batches_settled": self.batches_settled,
                    "jobs_settled": self.jobs_settled,
                    "total_charge_micro_usdc": self.total_charge_micro_usdc,
                    "total_deferred": self.total_deferred,
                    "total_skipped": self.total_skipped,
                    "jobs_refused": self.jobs_refused,
                    "last_skip_reason": self.last_skip_reason,
                    "avg_gas_per_job": avg_gas_per_job,
                    "last_cycle_at": self.last_cycle_at,
                    "last_error": self.last_error,
                    "consecutive_errors": self.consecutive_errors,
                },
                "recent_settlements": recent,
            }


def _make_handler(telemetry: _KeeperTelemetry) -> type[BaseHTTPRequestHandler]:
    class _StatusHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path in ("/", "/healthz"):
                snap = telemetry.snapshot()
                metrics = snap["metrics"]
                # `low_gas` is reported but is not a failure: a keeper below the warning level can
                # still settle, and a 503 would make Railway reject the deployment.
                stalled = time.time() - (metrics["last_cycle_at"] or snap["started_at"]) > CYCLE_STALL_SEC
                unhealthy = stalled or (metrics["last_error"] is not None and metrics["consecutive_errors"] >= 3)
                status_code = 503 if unhealthy else 200
                self._send_json(
                    status_code,
                    {
                        "status": "unhealthy" if unhealthy else snap["status"],
                        "uptime_seconds": snap["uptime_seconds"],
                        "consecutive_errors": metrics["consecutive_errors"],
                        "low_gas": snap["low_gas"],
                        "total_skipped": metrics["total_skipped"],
                        "providers": snap["providers"],
                        "problems": snap["problems"],
                    },
                )
                return
            if path == "/api/status":
                self._send_json(200, telemetry.snapshot())
                return
            self._send_json(404, {"error": "not_found"})

    return _StatusHandler


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _fatal(message: str) -> int:
    print(f"[timp-keeper] fatal: {message}", file=sys.stderr, flush=True)
    return 2


class _CannotStart(Exception):
    """The key and the text of the alert about it."""


def main(argv: Sequence[str] = ()) -> int:
    opened: list[Alerts] = []
    problem = ("start", "The keeper cannot start. Its log says why.")
    code = 2
    try:
        code = _run(argv, opened)
    except _CannotStart as exc:
        problem = exc.args
    except ValueError as exc:  # A setting that cannot work, such as a bad number.
        code = _fatal(_redact_error(str(exc)))
    finally:
        for alerts in opened:
            if code:
                alerts.update(dict([problem]))
            alerts.close(10.0)
    return code


def _run(argv: Sequence[str], opened: list[Alerts]) -> int:
    parser = argparse.ArgumentParser(prog="keeper/runner.py", description="TIMP keeper with a status page.")
    parser.add_argument(
        "--providers-config",
        default=os.environ.get("TIMP_PROVIDERS_CONFIG", "").strip() or None,
        help="File with all providers, as for `python -m timp.keeper` (or TIMP_PROVIDERS_CONFIG).",
    )
    parser.add_argument(
        "--private-key-file",
        default=os.environ.get("TIMP_KEEPER_PRIVATE_KEY_FILE", "").strip() or None,
        help="File with the private key of the keeper (or TIMP_KEEPER_PRIVATE_KEY_FILE).",
    )
    args = parser.parse_args(list(argv))
    config_file = args.providers_config
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    allow_unsafe = _env_flag("TIMP_ALLOW_UNSAFE_DEFAULTS")

    rpc_url = os.environ.get("TIMP_RPC_URL", "").strip()
    contract_address = os.environ.get("TIMP_CONTRACT_ADDRESS", "").strip()
    keeper_private_key = os.environ.get("TIMP_KEEPER_PRIVATE_KEY", "").strip()
    if args.private_key_file:
        try:
            keeper_private_key = Path(args.private_key_file).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError) as exc:
            return _fatal(f"cannot read the private key file: {type(exc).__name__}")
    provider_url = (
        os.environ.get("TIMP_PROVIDER_URL", "").strip()
        or os.environ.get("TIMP_PROVIDERS", "").split(",")[0].strip()
    )
    outbox_token = os.environ.get("TIMP_OUTBOX_TOKEN", "").strip()
    provider_tls_spki = os.environ.get("TIMP_PROVIDER_TLS_SPKI", "").strip() or None
    registry_url = os.environ.get("TIMP_REGISTRY_URL", "").strip() or None
    state_dir = os.environ.get("TIMP_KEEPER_STATE_DIR", "/data/keeper")
    poll_interval_s = _env_float("TIMP_POLL_INTERVAL_SECONDS", 15.0)
    port = _env_int("PORT", 8080)
    if not 0 <= port <= 65535:
        return _fatal("PORT must be a number from 0 to 65535")
    expected_chain_id = _env_opt_int("TIMP_EXPECTED_CHAIN_ID") or _env_opt_int("TIMP_CHAIN_ID")
    allowed_provider = os.environ.get("TIMP_ALLOWED_PROVIDER_ADDRESS", "").strip() or None
    allowed_meter = os.environ.get("TIMP_ALLOWED_METER_ADDRESS", "").strip() or None
    low_gas_threshold_wei = _env_int("TIMP_LOW_GAS_THRESHOLD_WEI", 1_000_000_000_000_000)

    missing: list[str] = []
    if not rpc_url:
        missing.append("TIMP_RPC_URL")
    if not contract_address:
        missing.append("TIMP_CONTRACT_ADDRESS")
    if not keeper_private_key:
        missing.append("TIMP_KEEPER_PRIVATE_KEY")
    if not config_file and not provider_url:
        missing.append("TIMP_PROVIDERS_CONFIG (or TIMP_PROVIDER_URL or TIMP_PROVIDERS)")
    if not config_file and not outbox_token:
        missing.append("TIMP_OUTBOX_TOKEN")
    if not allow_unsafe and expected_chain_id is None:
        missing.append("TIMP_EXPECTED_CHAIN_ID (or TIMP_CHAIN_ID)")
    if not allow_unsafe and not config_file:
        if not provider_tls_spki:
            missing.append("TIMP_PROVIDER_TLS_SPKI")
        if not allowed_provider:
            missing.append("TIMP_ALLOWED_PROVIDER_ADDRESS")
        if not allowed_meter:
            missing.append("TIMP_ALLOWED_METER_ADDRESS")
    if missing:
        print(
            "[timp-keeper] fatal: missing required environment variable(s): "
            + ", ".join(missing)
            + (" (set TIMP_ALLOW_UNSAFE_DEFAULTS=1 for local devnet only)" if not allow_unsafe else ""),
            file=sys.stderr,
            flush=True,
        )
        return 2

    try:
        _parse_private_key(keeper_private_key)  # Its error does not show the key.
        confirmations = _parse_confirmations(os.environ.get("TIMP_CONFIRMATIONS", "").strip() or "15")
        outbox_token = _clean_token(outbox_token, "TIMP_OUTBOX_TOKEN")
    except ValueError as exc:
        print(f"[timp-keeper] fatal: {exc}", file=sys.stderr, flush=True)
        return 2

    os.makedirs(state_dir, exist_ok=True)
    probe = Path(state_dir) / ".write_probe"
    try:
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
    except OSError as exc:
        print(
            f"[timp-keeper] fatal: state_dir {state_dir!r} is not writable ({exc}); "
            "on Railway volumes set RAILWAY_RUN_UID=0",
            file=sys.stderr,
            flush=True,
        )
        return 2

    try:
        alerts = Alerts.from_env("TIMP keeper", Path(state_dir) / "alerts.json")
    except ValueError as exc:
        return _fatal(str(exc))
    if alerts is not None:
        opened.append(alerts)

    if config_file:
        fixed = {
            "TIMP_PROVIDER_URL or TIMP_PROVIDERS": provider_url,
            "TIMP_OUTBOX_TOKEN": outbox_token,
            "TIMP_PROVIDER_TLS_SPKI": provider_tls_spki,
            "TIMP_ALLOWED_PROVIDER_ADDRESS": allowed_provider,
            "TIMP_ALLOWED_METER_ADDRESS": allowed_meter,
        }
        if any(fixed.values()):
            return _fatal(
                "a providers file replaces the settings of one fixed provider; remove "
                + ", ".join(name for name, value in fixed.items() if value)
            )
        try:
            providers = _parse_providers_config(Path(config_file).read_text(encoding="utf-8"), Path(config_file))
        except (OSError, ValueError) as exc:
            return _fatal(f"cannot use the providers file: {exc}")
    else:
        origin = provider_url.rstrip("/")
        identities = (
            {origin: [(Web3.to_checksum_address(allowed_provider), Web3.to_checksum_address(allowed_meter))]}
            if allowed_provider and allowed_meter
            else {}
        )
        providers = ProvidersConfig(
            [origin],
            {origin: {"Authorization": f"Bearer {outbox_token}"}},
            {origin: provider_tls_spki} if provider_tls_spki else {},
            identities,
            {},
        )

    web3 = Web3(_NodeConnection(rpc_url, request_kwargs={"timeout": 20}))
    try:
        chain_id = int(web3.eth.chain_id)
    except Exception as exc:
        _fatal(f"cannot read the chain ID: {_redact_error(str(exc))}")
        raise _CannotStart("failing", "The keeper cannot start, because its blockchain node does not answer.") from None
    if expected_chain_id is not None and chain_id != expected_chain_id:
        print(
            f"[timp-keeper] fatal: RPC chain_id={chain_id} does not match expected_chain_id={expected_chain_id}",
            file=sys.stderr,
            flush=True,
        )
        return 2
    checksum_contract = Web3.to_checksum_address(contract_address)
    if not web3.eth.get_code(checksum_contract):
        print(
            f"[timp-keeper] fatal: no contract bytecode found at {checksum_contract} on chain {chain_id}",
            file=sys.stderr,
            flush=True,
        )
        return 2
    keeper_addr = Account.from_key(keeper_private_key).address
    try:
        initial_balance_wei = int(web3.eth.get_balance(keeper_addr))
    except Exception as exc:
        print(f"[timp-keeper] warning: could not read initial keeper ETH balance: {_redact_error(str(exc))}", file=sys.stderr, flush=True)
        initial_balance_wei = None
    if initial_balance_wei == 0 and not allow_unsafe:
        print(
            f"[timp-keeper] fatal: keeper {keeper_addr} has 0 ETH on chain {chain_id}; fund gas wallet before starting",
            file=sys.stderr,
            flush=True,
        )
        raise _CannotStart("low_eth", f"The keeper cannot start, because its wallet {keeper_addr} holds no ETH for gas.")

    try:
        fee_limits = {
            argument: _gwei_to_wei(float(os.environ[name]), name)
            for argument, name in (
                ("max_fee_per_gas_wei", "TIMP_MAX_FEE_GWEI"),
                ("max_priority_fee_per_gas_wei", "TIMP_MAX_PRIORITY_FEE_GWEI"),
            )
            if os.environ.get(name, "").strip()
        }
        if "max_fee_per_gas_wei" in fee_limits:  # The default for the priority fee can be above a low limit.
            fee_limits.setdefault(
                "max_priority_fee_per_gas_wei",
                min(fee_limits["max_fee_per_gas_wei"], DEFAULT_MAX_PRIORITY_FEE_PER_GAS_WEI),
            )
    except ValueError as exc:
        return _fatal(str(exc))
    contract = web3.eth.contract(
        address=Web3.to_checksum_address(contract_address),
        abi=DELIVERY_CHANNEL_ABI,
    )

    config = KeeperConfig(
        min_batch_size=_env_int("TIMP_MIN_BATCH_SIZE", 8),
        max_batch_wait_seconds=_env_float("TIMP_MAX_BATCH_WAIT_SECONDS", 300.0),
        deadline_urgency_seconds=_env_float("TIMP_DEADLINE_URGENCY_SECONDS", 300.0),
        max_gas_cost_wei=_env_opt_int("TIMP_MAX_GAS_COST_WEI"),
        min_batch_value_micro_usdc=_env_int("TIMP_MIN_BATCH_VALUE_MICRO_USDC", 0),
        eth_usd_price=_env_opt_float("TIMP_ETH_USD_PRICE"),
        max_gas_to_value_ratio=_env_opt_float("TIMP_MAX_GAS_TO_VALUE_RATIO"),
    )

    keeper = KeeperService(
        w3=web3,
        contract=contract,
        private_key=keeper_private_key,
        provider_urls=providers.urls,
        origin_auth_headers=providers.auth_headers,
        origin_tls_pins=providers.tls_pins,
        allowed_identities_by_origin=providers.identities,
        allow_any_origin_identity=not config_file and not providers.identities,
        market_origins=providers.market,
        providers_config_path=config_file,
        quarantine_path=Path(state_dir) / "quarantine.json",
        tx_state_path=Path(state_dir) / "tx_state.json",
        expected_chain_id=expected_chain_id,
        config=config,
        confirmations=confirmations,
        max_gas_per_provider_per_day=_env_opt_int("TIMP_MAX_GAS_PER_PROVIDER_PER_DAY"),
        **fee_limits,
    )
    keeper.set_providers(providers)  # With its limits.

    telemetry = _KeeperTelemetry(
        chain_id=chain_id,
        contract_address=contract_address,
        keeper_address=keeper_addr,
        provider_urls=providers.urls,
        registry_url=registry_url,
        low_gas_threshold_wei=low_gas_threshold_wei,
    )
    telemetry.record_balance(initial_balance_wei)
    try:
        watch = KeeperWatch(keeper, alerts)
    except ValueError as exc:
        return _fatal(str(exc))

    stop_event = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    server = ThreadingHTTPServer(("0.0.0.0", port), _make_handler(telemetry))
    http_thread = threading.Thread(target=server.serve_forever, daemon=True)
    http_thread.start()
    bal_str = f"{initial_balance_wei / 1e18:.6f} ETH" if initial_balance_wei is not None else "unknown"
    print(
        f"[timp-keeper] status API listening on :{port} (chain={chain_id}, keeper={keeper_addr}, balance={bal_str})",
        flush=True,
    )

    try:
        while not stop_event.is_set():
            report = None
            try:
                report = keeper.settle_once()
                keeper._log_problems(report)
                telemetry.record_cycle(report, web3=web3)
            except Exception as exc:
                telemetry.record_error(exc)
                print(
                    f"[timp-keeper] cycle error: {_redact_error(f'{type(exc).__name__}: {exc}', max_len=500)}",
                    file=sys.stderr,
                    flush=True,
                )
            watch.after_cycle(report)
            telemetry.record_watch(watch)
            stop_event.wait(timeout=max(1.0, poll_interval_s))
    finally:
        server.shutdown()
        server.server_close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
