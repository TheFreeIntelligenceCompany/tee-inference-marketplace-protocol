"""TIMP v1 settlement keeper: polls provider outboxes, batches claims, and closes expired channels."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import json
import threading
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from eth_utils import to_checksum_address
from web3 import Web3
from web3.contract import Contract
from web3.exceptions import ContractLogicError, Web3Exception
from web3.logs import DISCARD

from .wire import (
    ClaimEnvelope,
    address_from_privkey,
    envelope_from_dict,
)

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
DEFAULT_MAX_BATCH = 8
MAX_ALLOWED_BATCH = 16
DEFAULT_DEADLINE_MARGIN_SEC = 30
DEFAULT_GAS_LIMIT = 6_000_000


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


@dataclass
class SettlementReport:
    """Structured summary of one keeper settlement cycle."""

    tx_hashes: list[bytes] = field(default_factory=list)
    delivered: list[SettledJob] = field(default_factory=list)
    skipped: list[SkippedJob] = field(default_factory=list)
    already_paid: list[tuple[bytes, bytes]] = field(default_factory=list)
    expired_filtered: list[tuple[bytes, bytes]] = field(default_factory=list)
    acknowledged: list[tuple[bytes, bytes]] = field(default_factory=list)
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
    ) -> None:
        if not (1 <= max_batch <= MAX_ALLOWED_BATCH):
            raise ValueError(f"max_batch must be in [1, {MAX_ALLOWED_BATCH}]")
        if deadline_margin_sec < 0:
            raise ValueError("deadline_margin_sec must be non-negative")

        self.w3 = w3
        self.contract = contract
        self.provider_urls = [url.rstrip("/") for url in provider_urls]
        self.max_batch = max_batch
        self.deadline_margin_sec = deadline_margin_sec
        self.http_timeout = http_timeout
        self.gas_limit = gas_limit
        self.auth_headers = dict(auth_headers or {})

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
    # HTTP Outbox Transport
    # ------------------------------------------------------------------

    def poll_outbox(self, provider_url: str) -> list[ClaimEnvelope]:
        """Fetch pending `ClaimEnvelope` items from `<provider_url>/v1/outbox`."""
        url = f"{provider_url.rstrip('/')}/v1/outbox"
        req = Request(url, headers={"Accept": "application/json", **self.auth_headers}, method="GET")
        with urlopen(req, timeout=self.http_timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))

        if isinstance(payload, list):
            raw_items = payload
        elif isinstance(payload, Mapping):
            raw_items = (
                payload.get("envelopes")
                or payload.get("items")
                or payload.get("outbox")
                or []
            )
        else:
            raise ValueError(f"unexpected /v1/outbox payload type: {type(payload).__name__}")

        envelopes: list[ClaimEnvelope] = []
        for item in raw_items:
            if isinstance(item, Mapping) and "envelope" in item and isinstance(item["envelope"], Mapping):
                envelopes.append(envelope_from_dict(item["envelope"]))
            else:
                envelopes.append(envelope_from_dict(item))
        return envelopes

    def ack_outbox(
        self,
        provider_url: str,
        settled: Sequence[tuple[bytes, bytes] | tuple[bytes, bytes, bytes | None]],
    ) -> bool:
        """Acknowledge settled `(channel, job[, tx_hash])` items to `<provider_url>/v1/outbox/ack`."""
        if not settled:
            return True
        url = f"{provider_url.rstrip('/')}/v1/outbox/ack"
        items: list[dict[str, Any]] = []
        for entry in settled:
            ch = entry[0]
            jb = entry[1]
            tx_hash = entry[2] if len(entry) > 2 else None
            item: dict[str, Any] = {
                "channel": "0x" + ch.hex(),
                "job": "0x" + jb.hex(),
            }
            if tx_hash is not None:
                item["tx_hash"] = "0x" + tx_hash.hex()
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
                return 200 <= resp.status < 300
        except (HTTPError, URLError):
            return False

    # ------------------------------------------------------------------
    # Transaction Submission
    # ------------------------------------------------------------------

    def _send_tx(self, fn: Any) -> Any:
        tx_params: dict[str, Any] = {"from": self.sender}
        try:
            estimated = fn.estimate_gas({"from": self.sender})
            tx_params["gas"] = min(max(int(estimated * 1.25), estimated + 50_000), self.gas_limit)
        except (ContractLogicError, Web3Exception, ValueError):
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
        if envelopes is not None:
            sourced.extend((env, None) for env in envelopes)
        else:
            urls = list(provider_urls) if provider_urls is not None else self.provider_urls
            for url in urls:
                for env in self.poll_outbox(url):
                    sourced.append((env, url))
        return self._settle_sourced(
            sourced,
            filter_expired=filter_expired,
            use_single_claim=use_single_claim,
        )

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
        if not sourced:
            return report

        now = int(self.w3.eth.get_block("latest")["timestamp"])
        eligible: list[tuple[ClaimEnvelope, str | None]] = []
        seen: set[tuple[bytes, bytes]] = set()
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None]]] = {}

        for env, url in sourced:
            key = (env.channel, env.receipt.job)
            if key in seen:
                continue
            seen.add(key)

            if self.contract.functions.paidJob(env.channel, env.receipt.job).call():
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
                    to_ack.setdefault(url, []).append((env.channel, env.receipt.job, None))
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

        for start in range(0, len(eligible), self.max_batch):
            batch = eligible[start : start + self.max_batch]
            self._submit_batch(batch, report, to_ack, use_single_claim=use_single_claim)

        for url, ack_items in to_ack.items():
            if self.ack_outbox(url, ack_items):
                report.acknowledged.extend((ch, jb) for ch, jb, _ in ack_items)

        return report

    def _submit_batch(
        self,
        batch: Sequence[tuple[ClaimEnvelope, str | None]],
        report: SettlementReport,
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None]]],
        *,
        use_single_claim: bool,
    ) -> None:
        url_by_key = {(env.channel, env.receipt.job): url for env, url in batch}

        if len(batch) == 1 and use_single_claim:
            env, url = batch[0]
            try:
                receipt = self._send_tx(self.contract.functions.claim(*env.as_claim_args()))
            except (ContractLogicError, Web3Exception, ValueError):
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

            self._parse_receipt_logs(receipt, tx_hash, url_by_key, report, to_ack)
            return

        entries = [env.as_claim_args() for env, _ in batch]
        receipt = self._send_tx(self.contract.functions.settleMany(entries))
        tx_hash = bytes(receipt["transactionHash"])
        report.tx_hashes.append(tx_hash)
        report.gas_used += int(receipt["gasUsed"])

        if receipt["status"] != 1:
            for idx, (env, url) in enumerate(batch):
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

        self._parse_receipt_logs(receipt, tx_hash, url_by_key, report, to_ack)

    def _parse_receipt_logs(
        self,
        receipt: Any,
        tx_hash: bytes,
        url_by_key: Mapping[tuple[bytes, bytes], str | None],
        report: SettlementReport,
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None]]],
    ) -> None:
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
                to_ack.setdefault(url, []).append((ch, jb, tx_hash))

        if hasattr(self.contract.events, "Skipped"):
            skipped_logs = self.contract.events.Skipped().process_receipt(receipt, errors=DISCARD)
            for log in skipped_logs:
                args = log["args"]
                ch = bytes(args["channel"])
                jb = bytes(args["job"])
                url = url_by_key.get((ch, jb))
                raw_reason = args.get("reason", b"") if hasattr(args, "get") else getattr(args, "reason", b"")
                report.skipped.append(
                    SkippedJob(
                        channel=ch,
                        job=jb,
                        reason="onchain_skipped",
                        index=int(args["index"]),
                        tx_hash=tx_hash,
                        provider_url=url,
                        revert_data=bytes(raw_reason) if raw_reason else b"",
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
