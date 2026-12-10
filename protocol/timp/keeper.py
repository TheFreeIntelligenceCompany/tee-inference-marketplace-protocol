"""TIMP v1 settlement keeper: polls provider outboxes, batches claims, and closes expired channels."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import threading
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from eth_utils import keccak, to_checksum_address
from web3 import Web3
from web3.contract import Contract
from web3.exceptions import ContractLogicError, Web3Exception
from web3.logs import DISCARD

from .wire import (
    ClaimEnvelope,
    address_from_privkey,
    envelope_from_dict,
    envelope_to_dict,
)

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
DEFAULT_MAX_BATCH = 8
MAX_ALLOWED_BATCH = 16
DEFAULT_DEADLINE_MARGIN_SEC = 30
DEFAULT_GAS_LIMIT = 6_000_000
MAX_OUTBOX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_OUTBOX_PAGES = 50

# Deterministic BilateralChannel custom error selectors that will never succeed on retry.
DETERMINISTIC_REVERT_SELECTORS: frozenset[bytes] = frozenset(
    keccak(text=sig)[:4]
    for sig in (
        "ChannelInactive()",
        "InvalidClaimWindow()",
        "InvalidOrPaidJob()",
        "InvalidAuthorization()",
        "InvalidReceipt()",
        "InvalidPackageSize()",
        "InvalidDelivery()",
        "CapExceeded()",
    )
)


def _read_bounded(stream: Any, max_bytes: int) -> bytes:
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"HTTP response exceeded maximum allowed size ({max_bytes} bytes)")
    return bytes(data)


def _envelope_fingerprint(env: ClaimEnvelope) -> str:
    raw = json.dumps(envelope_to_dict(env), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _estimate_entry_gas(env: ClaimEnvelope) -> int:
    """Conservative upper-bound gas estimate for a single `DeliveryChannel.Entry`."""
    return (
        140_000
        + len(env.encrypted) * 24
        + len(env.voucher_sig) * 16
        + len(env.witness_sig) * 16
    )


def _normalize_bytes32(value: bytes | bytearray | str) -> bytes:
    if isinstance(value, str):
        raw_hex = value[2:] if value.startswith(("0x", "0X")) else value
        raw = bytes.fromhex(raw_hex)
    else:
        raw = bytes(value)
    if len(raw) != 32:
        raise ValueError(f"expected 32 bytes, got {len(raw)}")
    return raw


@dataclass(frozen=True)
class SettledJob:
    """A single job confirmed via a `Delivered` event."""

    channel: bytes
    job: bytes
    amount: int
    package_hash: bytes
    tx_hash: bytes
    provider_url: str | None = None


@dataclass(frozen=True)
class SkippedJob:
    """A job skipped either before submission or on-chain via `Skipped`."""

    channel: bytes
    job: bytes
    reason: str
    index: int | None = None
    tx_hash: bytes | None = None
    provider_url: str | None = None
    revert_data: bytes = b""


@dataclass(frozen=True)
class ClosedChannel:
    """Result of closing an expired channel on-chain."""

    channel: bytes
    returned: int
    tx_hash: bytes
    gas_used: int


@dataclass(frozen=True)
class PendingSettlement:
    """A mined settlement awaiting confirmation depth before final acknowledgement."""

    channel: bytes
    job: bytes
    tx_hash: bytes
    block_number: int
    block_hash: bytes
    provider_url: str


@dataclass
class SettlementReport:
    """Structured summary of one keeper settlement cycle."""

    tx_hashes: list[bytes] = field(default_factory=list)
    delivered: list[SettledJob] = field(default_factory=list)
    skipped: list[SkippedJob] = field(default_factory=list)
    already_paid: list[tuple[bytes, bytes]] = field(default_factory=list)
    expired_filtered: list[tuple[bytes, bytes]] = field(default_factory=list)
    acknowledged: list[tuple[bytes, bytes]] = field(default_factory=list)
    provider_errors: dict[str, str] = field(default_factory=dict)
    malformed_rows: int = 0
    gas_used: int = 0

    @property
    def settled_count(self) -> int:
        return len(self.delivered)

    @property
    def skipped_count(self) -> int:
        return len(self.skipped)

    @property
    def total_amount(self) -> int:
        return sum(item.amount for item in self.delivered)


class KeeperService:
    """Relayer/keeper that drains provider outboxes into `DeliveryChannel`."""

    def __init__(
        self,
        w3: Web3,
        contract: Contract,
        *,
        sender: str | None = None,
        private_key: bytes | str | None = None,
        provider_urls: Sequence[str] = (),
        max_batch: int = DEFAULT_MAX_BATCH,
        deadline_margin_sec: int = DEFAULT_DEADLINE_MARGIN_SEC,
        http_timeout: float = 10.0,
        gas_limit: int = DEFAULT_GAS_LIMIT,
        auth_headers: Mapping[str, str] | None = None,
        confirmations: int | None = None,
        quarantine_path: str | Path | None = None,
        max_transient_retries: int = 3,
    ) -> None:
        if not (1 <= max_batch <= MAX_ALLOWED_BATCH):
            raise ValueError(f"max_batch must be in [1, {MAX_ALLOWED_BATCH}]")
        if deadline_margin_sec < 0:
            raise ValueError("deadline_margin_sec must be non-negative")
        if confirmations is not None and (isinstance(confirmations, bool) or confirmations < 0):
            raise ValueError("confirmations must be None or a non-negative integer")
        if max_transient_retries < 1:
            raise ValueError("max_transient_retries must be >= 1")

        self.w3 = w3
        self.contract = contract
        self.provider_urls = [url.rstrip("/") for url in provider_urls]
        self.max_batch = max_batch
        self.deadline_margin_sec = deadline_margin_sec
        self.http_timeout = http_timeout
        self.gas_limit = gas_limit
        self.auth_headers = dict(auth_headers or {})
        self.confirmations = confirmations
        self.max_transient_retries = max_transient_retries
        self._quarantine_path = Path(quarantine_path) if quarantine_path is not None else None
        self._quarantine: dict[str, int] = {}
        self._pending_acks: dict[tuple[bytes, bytes], PendingSettlement] = {}
        self._load_quarantine()

        self._private_key: bytes | None = None
        if private_key is not None:
            if isinstance(private_key, str):
                raw_hex = private_key[2:] if private_key.startswith(("0x", "0X")) else private_key
                self._private_key = bytes.fromhex(raw_hex)
            else:
                self._private_key = bytes(private_key)
            derived = address_from_privkey(self._private_key)
            if sender is not None and to_checksum_address(sender) != derived:
                raise ValueError("sender address does not match private_key")
            self.sender = derived
        elif sender is not None:
            self.sender = to_checksum_address(sender)
        elif w3.eth.accounts:
            self.sender = to_checksum_address(w3.eth.accounts[0])
        else:
            raise ValueError("either sender, private_key, or an unlocked w3 account is required")

        self._stop_event = threading.Event()

    # ------------------------------------------------------------------
    # Quarantine & Confirmation Anchor Helpers
    # ------------------------------------------------------------------

    def _load_quarantine(self) -> None:
        if self._quarantine_path is None or not self._quarantine_path.exists():
            return
        try:
            data = json.loads(self._quarantine_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._quarantine = {str(k): int(v) for k, v in data.items()}
        except Exception:
            self._quarantine = {}

    def _save_quarantine(self) -> None:
        if self._quarantine_path is None:
            return
        self._quarantine_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._quarantine_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._quarantine, sort_keys=True), encoding="utf-8")
        tmp.replace(self._quarantine_path)

    def _quarantine_key(self, env: ClaimEnvelope) -> str:
        return f"{env.channel.hex()}:{env.receipt.job.hex()}:{_envelope_fingerprint(env)}"

    def is_quarantined(self, env: ClaimEnvelope) -> bool:
        return self._quarantine.get(self._quarantine_key(env), 0) >= self.max_transient_retries

    def _record_failure(self, env: ClaimEnvelope, *, deterministic: bool) -> None:
        key = self._quarantine_key(env)
        if deterministic:
            self._quarantine[key] = self.max_transient_retries
        else:
            self._quarantine[key] = self._quarantine.get(key, 0) + 1
        self._save_quarantine()

    def _anchor_block(self) -> Any:
        if self.confirmations is None:
            try:
                return self.w3.eth.get_block("finalized")
            except Exception:
                return self.w3.eth.get_block("latest")
        head = int(self.w3.eth.block_number)
        target = max(0, head - self.confirmations)
        return self.w3.eth.get_block(target)

    def reconcile_pending(self) -> list[tuple[bytes, bytes]]:
        """Finalize acks for confirmed settlements and drop reorged/orphaned ones."""
        if not self._pending_acks:
            return []
        anchor = self._anchor_block()
        anchor_num = int(anchor["number"])
        confirmed_acks: list[tuple[bytes, bytes]] = []
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None, int | None, bytes | None]]] = {}
        drop_keys: list[tuple[bytes, bytes]] = []

        for key, pending in list(self._pending_acks.items()):
            try:
                blk = self.w3.eth.get_block(pending.block_number)
                is_canonical = bytes(blk["hash"]) == pending.block_hash
            except Exception:
                is_canonical = False
            if not is_canonical:
                # Reorged out: drop from pending so the next poll/cycle retries it.
                drop_keys.append(key)
                continue
            if pending.block_number <= anchor_num:
                if self.contract.functions.paidJob(pending.channel, pending.job).call(
                    block_identifier=anchor_num
                ):
                    to_ack.setdefault(pending.provider_url, []).append(
                        (
                            pending.channel,
                            pending.job,
                            pending.tx_hash,
                            pending.block_number,
                            pending.block_hash,
                        )
                    )
                    drop_keys.append(key)

        for key in drop_keys:
            self._pending_acks.pop(key, None)

        for url, ack_items in to_ack.items():
            if self.ack_outbox(url, ack_items):
                confirmed_acks.extend((item[0], item[1]) for item in ack_items)
        return confirmed_acks

    # ------------------------------------------------------------------
    # HTTP Outbox Transport
    # ------------------------------------------------------------------

    def poll_outbox(self, provider_url: str) -> list[ClaimEnvelope]:
        """Fetch all pending `ClaimEnvelope` items from `<provider_url>/v1/outbox` with pagination.

        Malformed individual rows are isolated and skipped rather than aborting valid rows.
        """
        base = f"{provider_url.rstrip('/')}/v1/outbox"
        envelopes: list[ClaimEnvelope] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()

        for _ in range(MAX_OUTBOX_PAGES):
            url = f"{base}?{urlencode({'cursor': cursor})}" if cursor else base
            req = Request(url, headers={"Accept": "application/json", **self.auth_headers}, method="GET")
            with urlopen(req, timeout=self.http_timeout) as resp:
                raw_body = _read_bounded(resp, MAX_OUTBOX_RESPONSE_BYTES)
                payload = json.loads(raw_body.decode("utf-8"))

            next_cursor: str | None = None
            if isinstance(payload, list):
                raw_items = payload
            elif isinstance(payload, Mapping):
                raw_items = (
                    payload.get("envelopes")
                    or payload.get("items")
                    or payload.get("outbox")
                    or []
                )
                nc = payload.get("next_cursor")
                if isinstance(nc, str) and nc:
                    next_cursor = nc
            else:
                raise ValueError(f"unexpected /v1/outbox payload type: {type(payload).__name__}")

            for item in raw_items:
                try:
                    if isinstance(item, Mapping) and "envelope" in item and isinstance(item["envelope"], Mapping):
                        envelopes.append(envelope_from_dict(item["envelope"]))
                    else:
                        envelopes.append(envelope_from_dict(item))
                except Exception:
                    continue

            if not next_cursor or next_cursor in seen_cursors:
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor

        return envelopes

    def ack_outbox(
        self,
        provider_url: str,
        settled: Sequence[
            tuple[bytes, bytes]
            | tuple[bytes, bytes, bytes | None]
            | tuple[bytes, bytes, bytes | None, int | None, bytes | None]
        ],
    ) -> bool:
        """Acknowledge settled `(channel, job[, tx_hash[, block_number, block_hash]])` items."""
        if not settled:
            return True
        url = f"{provider_url.rstrip('/')}/v1/outbox/ack"
        items: list[dict[str, Any]] = []
        for entry in settled:
            ch = entry[0]
            jb = entry[1]
            tx_hash = entry[2] if len(entry) > 2 else None
            block_number = entry[3] if len(entry) > 3 else None
            block_hash = entry[4] if len(entry) > 4 else None
            item: dict[str, Any] = {
                "channel": "0x" + ch.hex(),
                "job": "0x" + jb.hex(),
            }
            if tx_hash is not None:
                item["tx_hash"] = "0x" + tx_hash.hex()
            if block_number is not None:
                item["block_number"] = int(block_number)
            if block_hash is not None:
                item["block_hash"] = "0x" + bytes(block_hash).hex()
            items.append(item)
        body = json.dumps({"items": items}).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            **self.auth_headers,
        }
        req = Request(url, data=body, headers=headers, method="POST")
        try:
            with urlopen(req, timeout=self.http_timeout) as resp:
                if not (200 <= resp.status < 300):
                    return False
                raw = _read_bounded(resp, 65_536)
                if not raw:
                    return True
                try:
                    data = json.loads(raw.decode("utf-8"))
                except Exception:
                    return True
                if isinstance(data, Mapping) and "acknowledged" in data:
                    return int(data["acknowledged"]) > 0
                return True
        except (HTTPError, URLError, ValueError):
            return False

    # ------------------------------------------------------------------
    # Transaction Submission
    # ------------------------------------------------------------------

    def _send_tx(self, fn: Any, *, strict_gas_estimate: bool = False) -> Any:
        tx_params: dict[str, Any] = {"from": self.sender}
        try:
            estimated = fn.estimate_gas({"from": self.sender})
            if strict_gas_estimate and estimated > self.gas_limit:
                raise ValueError(f"estimated gas {estimated} exceeds gas_limit {self.gas_limit}")
            tx_params["gas"] = min(max(int(estimated * 1.25), estimated + 50_000), self.gas_limit)
        except (ContractLogicError, Web3Exception, ValueError):
            if strict_gas_estimate:
                raise
            tx_params["gas"] = self.gas_limit

        if self._private_key is not None:
            tx_params["nonce"] = self.w3.eth.get_transaction_count(self.sender, "pending")
            built = fn.build_transaction(tx_params)
            signed = self.w3.eth.account.sign_transaction(built, self._private_key)
            tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        else:
            tx_hash = fn.transact(tx_params)
        return self.w3.eth.wait_for_transaction_receipt(tx_hash)

    # ------------------------------------------------------------------
    # Settlement
    # ------------------------------------------------------------------

    def _partition_batches(
        self,
        eligible: Sequence[tuple[ClaimEnvelope, str | None]],
    ) -> list[list[tuple[ClaimEnvelope, str | None]]]:
        """Pack eligible envelopes into gas-bounded batches respecting `max_batch` and `gas_limit`."""
        gas_budget = max(300_000, int(self.gas_limit * 0.9))
        batches: list[list[tuple[ClaimEnvelope, str | None]]] = []
        current: list[tuple[ClaimEnvelope, str | None]] = []
        current_gas = 50_000  # base tx + settleMany overhead

        for entry in eligible:
            env = entry[0]
            est = _estimate_entry_gas(env)
            if current and (len(current) >= self.max_batch or current_gas + est > gas_budget):
                batches.append(current)
                current = []
                current_gas = 50_000
            current.append(entry)
            current_gas += est

        if current:
            batches.append(current)
        return batches

    def settle_once(
        self,
        envelopes: Sequence[ClaimEnvelope] | None = None,
        *,
        provider_urls: Sequence[str] | None = None,
        filter_expired: bool = True,
        use_single_claim: bool = True,
    ) -> SettlementReport:
        """Poll configured provider outboxes (or use `envelopes`) and settle eligible claims."""
        sourced: list[tuple[ClaimEnvelope, str | None]] = []
        provider_errors: dict[str, str] = {}
        if envelopes is not None:
            sourced.extend((env, None) for env in envelopes)
        else:
            urls = list(provider_urls) if provider_urls is not None else self.provider_urls
            for url in urls:
                try:
                    for env in self.poll_outbox(url):
                        sourced.append((env, url))
                except Exception as exc:
                    provider_errors[url] = str(exc)
        report = self._settle_sourced(
            sourced,
            filter_expired=filter_expired,
            use_single_claim=use_single_claim,
        )
        report.provider_errors.update(provider_errors)
        return report

    def settle_envelopes(
        self,
        envelopes: Sequence[ClaimEnvelope],
        *,
        provider_url: str | None = None,
        filter_expired: bool = True,
        use_single_claim: bool = True,
    ) -> SettlementReport:
        """Filter, batch, and submit a list of `ClaimEnvelope` objects."""
        sourced = [(env, provider_url) for env in envelopes]
        return self._settle_sourced(
            sourced,
            filter_expired=filter_expired,
            use_single_claim=use_single_claim,
        )

    def _settle_sourced(
        self,
        sourced: Sequence[tuple[ClaimEnvelope, str | None]],
        *,
        filter_expired: bool,
        use_single_claim: bool,
    ) -> SettlementReport:
        report = SettlementReport()
        # First reconcile any previously mined provisional settlements.
        report.acknowledged.extend(self.reconcile_pending())
        if not sourced:
            return report

        anchor = self._anchor_block()
        anchor_num = int(anchor["number"])
        now = int(self.w3.eth.get_block("latest")["timestamp"])
        eligible: list[tuple[ClaimEnvelope, str | None]] = []
        seen: set[tuple[bytes, bytes]] = set()
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None, int | None, bytes | None]]] = {}

        for env, url in sourced:
            key = (env.channel, env.receipt.job)
            if key in seen:
                continue
            seen.add(key)

            if self.is_quarantined(env):
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="quarantined",
                        provider_url=url,
                    )
                )
                continue

            if self.contract.functions.paidJob(env.channel, env.receipt.job).call(
                block_identifier=anchor_num
            ):
                report.already_paid.append(key)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="already_paid",
                        provider_url=url,
                    )
                )
                if url is not None:
                    to_ack.setdefault(url, []).append(
                        (env.channel, env.receipt.job, None, anchor_num, bytes(anchor["hash"]))
                    )
                continue

            # If paid at latest but not yet at anchor, avoid duplicate submission without premature ack.
            if self.contract.functions.paidJob(env.channel, env.receipt.job).call():
                report.already_paid.append(key)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="pending_finality",
                        provider_url=url,
                    )
                )
                continue

            if filter_expired and env.valid_until <= now + self.deadline_margin_sec:
                report.expired_filtered.append(key)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="expiring_soon",
                        provider_url=url,
                    )
                )
                continue

            eligible.append((env, url))

        # Schedule claims globally by earliest expiry first.
        eligible.sort(key=lambda item: item[0].valid_until)

        for batch in self._partition_batches(eligible):
            # Re-check chain timestamp immediately before every batch submission.
            batch_now = int(self.w3.eth.get_block("latest")["timestamp"])
            live_batch: list[tuple[ClaimEnvelope, str | None]] = []
            for env, url in batch:
                if filter_expired and env.valid_until <= batch_now + self.deadline_margin_sec:
                    report.expired_filtered.append((env.channel, env.receipt.job))
                    report.skipped.append(
                        SkippedJob(
                            channel=env.channel,
                            job=env.receipt.job,
                            reason="expiring_soon",
                            provider_url=url,
                        )
                    )
                    continue
                live_batch.append((env, url))
            if live_batch:
                self._submit_batch(live_batch, report, to_ack, use_single_claim=use_single_claim)

        for url, ack_items in to_ack.items():
            if self.ack_outbox(url, ack_items):
                report.acknowledged.extend((item[0], item[1]) for item in ack_items)

        return report

    def _submit_batch(
        self,
        batch: Sequence[tuple[ClaimEnvelope, str | None]],
        report: SettlementReport,
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None, int | None, bytes | None]]],
        *,
        use_single_claim: bool,
    ) -> None:
        url_by_key = {(env.channel, env.receipt.job): url for env, url in batch}
        env_by_key = {(env.channel, env.receipt.job): env for env, _ in batch}

        if len(batch) == 1 and use_single_claim:
            env, url = batch[0]
            try:
                receipt = self._send_tx(self.contract.functions.claim(*env.as_claim_args()))
            except (ContractLogicError, Web3Exception, ValueError):
                self._record_failure(env, deterministic=False)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="tx_reverted",
                        index=0,
                        provider_url=url,
                    )
                )
                return

            tx_hash = bytes(receipt["transactionHash"])
            report.tx_hashes.append(tx_hash)
            report.gas_used += int(receipt["gasUsed"])

            if receipt["status"] != 1:
                self._record_failure(env, deterministic=False)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="tx_reverted",
                        index=0,
                        tx_hash=tx_hash,
                        provider_url=url,
                    )
                )
                return

            self._parse_receipt_logs(receipt, tx_hash, url_by_key, env_by_key, report, to_ack)
            return

        entries = [env.as_claim_args() for env, _ in batch]
        try:
            receipt = self._send_tx(
                self.contract.functions.settleMany(entries),
                strict_gas_estimate=len(batch) > 1,
            )
        except (ContractLogicError, Web3Exception, ValueError):
            if len(batch) > 1:
                mid = len(batch) // 2
                self._submit_batch(batch[:mid], report, to_ack, use_single_claim=use_single_claim)
                self._submit_batch(batch[mid:], report, to_ack, use_single_claim=use_single_claim)
                return
            env, url = batch[0]
            self._record_failure(env, deterministic=False)
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="tx_reverted",
                    index=0,
                    provider_url=url,
                )
            )
            return

        tx_hash = bytes(receipt["transactionHash"])
        report.tx_hashes.append(tx_hash)
        report.gas_used += int(receipt["gasUsed"])

        if receipt["status"] != 1:
            if len(batch) > 1:
                mid = len(batch) // 2
                self._submit_batch(batch[:mid], report, to_ack, use_single_claim=use_single_claim)
                self._submit_batch(batch[mid:], report, to_ack, use_single_claim=use_single_claim)
                return
            for idx, (env, url) in enumerate(batch):
                self._record_failure(env, deterministic=False)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="tx_reverted",
                        index=idx,
                        tx_hash=tx_hash,
                        provider_url=url,
                    )
                )
            return

        self._parse_receipt_logs(receipt, tx_hash, url_by_key, env_by_key, report, to_ack)

    def _parse_receipt_logs(
        self,
        receipt: Any,
        tx_hash: bytes,
        url_by_key: Mapping[tuple[bytes, bytes], str | None],
        env_by_key: Mapping[tuple[bytes, bytes], ClaimEnvelope],
        report: SettlementReport,
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None, int | None, bytes | None]]],
    ) -> None:
        block_number = int(receipt["blockNumber"])
        block_hash = bytes(receipt["blockHash"])
        anchor = self._anchor_block()
        is_confirmed = block_number <= int(anchor["number"])

        delivered_logs = self.contract.events.Delivered().process_receipt(receipt, errors=DISCARD)
        for log in delivered_logs:
            args = log["args"]
            ch = bytes(args["channel"])
            jb = bytes(args["job"])
            url = url_by_key.get((ch, jb))
            report.delivered.append(
                SettledJob(
                    channel=ch,
                    job=jb,
                    amount=int(args["amount"]),
                    package_hash=bytes(args["packageHash"]),
                    tx_hash=tx_hash,
                    provider_url=url,
                )
            )
            if url is not None:
                if is_confirmed:
                    to_ack.setdefault(url, []).append((ch, jb, tx_hash, block_number, block_hash))
                else:
                    # Record provisional settlement; send hint (provider keeps capacity reserved)
                    # and wait until confirmation anchor before finalizing ack.
                    self._pending_acks[(ch, jb)] = PendingSettlement(
                        channel=ch,
                        job=jb,
                        tx_hash=tx_hash,
                        block_number=block_number,
                        block_hash=block_hash,
                        provider_url=url,
                    )
                    self.ack_outbox(url, [(ch, jb, tx_hash, block_number, block_hash)])

        if hasattr(self.contract.events, "Skipped"):
            skipped_logs = self.contract.events.Skipped().process_receipt(receipt, errors=DISCARD)
            for log in skipped_logs:
                args = log["args"]
                ch = bytes(args["channel"])
                jb = bytes(args["job"])
                url = url_by_key.get((ch, jb))
                raw_reason = args.get("reason", b"") if hasattr(args, "get") else getattr(args, "reason", b"")
                revert_bytes = bytes(raw_reason) if raw_reason else b""
                env = env_by_key.get((ch, jb))
                if env is not None:
                    deterministic = len(revert_bytes) >= 4 and revert_bytes[:4] in DETERMINISTIC_REVERT_SELECTORS
                    self._record_failure(env, deterministic=deterministic)
                report.skipped.append(
                    SkippedJob(
                        channel=ch,
                        job=jb,
                        reason="onchain_skipped",
                        index=int(args["index"]),
                        tx_hash=tx_hash,
                        provider_url=url,
                        revert_data=revert_bytes,
                    )
                )

    # ------------------------------------------------------------------
    # Channel Closure
    # ------------------------------------------------------------------

    def close_expired_channels(self, channel_ids: Iterable[bytes | str]) -> list[ClosedChannel]:
        """Call `close(channel)` for every channel in `channel_ids` that is past deadline and open."""
        now = int(self.w3.eth.get_block("latest")["timestamp"])
        closed_results: list[ClosedChannel] = []

        for raw_id in channel_ids:
            ch = _normalize_bytes32(raw_id)
            state = self.contract.functions.state(ch).call()
            terms, buyer, _deposited, _spent, is_closed = state
            deadline = int(terms[3])
            if buyer == ZERO_ADDRESS or is_closed or now < deadline:
                continue

            receipt = self._send_tx(self.contract.functions.close(ch))
            if receipt["status"] != 1:
                continue
            tx_hash = bytes(receipt["transactionHash"])
            returned = 0
            closed_logs = self.contract.events.Closed().process_receipt(receipt, errors=DISCARD)
            for log in closed_logs:
                if bytes(log["args"]["channel"]) == ch:
                    returned = int(log["args"]["returned"])
                    break
            closed_results.append(
                ClosedChannel(
                    channel=ch,
                    returned=returned,
                    tx_hash=tx_hash,
                    gas_used=int(receipt["gasUsed"]),
                )
            )

        return closed_results

    # ------------------------------------------------------------------
    # Optional Polling Loop
    # ------------------------------------------------------------------

    def run_forever(self, poll_interval_sec: float = 2.0) -> None:
        """Continuously poll provider outboxes until `stop()` is called."""
        self._stop_event.clear()
        while not self._stop_event.is_set():
            try:
                self.settle_once()
            except Exception:
                pass
            self._stop_event.wait(poll_interval_sec)

    def stop(self) -> None:
        """Signal `run_forever()` to exit."""
        self._stop_event.set()
