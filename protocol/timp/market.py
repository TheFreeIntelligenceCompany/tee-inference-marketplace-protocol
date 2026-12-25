"""Open provider market: read listings from the chain and check each machine before using it.

A listing is an unverified advertisement. `MarketPolicy.appraise` is the only thing that makes a
machine usable, and it depends on nothing the lister says. See spec/MARKET.md.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import socket
import sqlite3
import sys
import threading
import time
from typing import Any

from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak, to_checksum_address
from web3 import Web3
from web3.exceptions import Web3Exception

from timp.buyer import (
    BlockedSoftwareError,
    CollateralError,
    ProviderRestartedError,
    TLSPinMismatchError,
    _build_pinned_ssl_context,
    _decode_quote_bytes,
    _parse_tdx_quote_body,
    _read_bounded,
    check_tx_fee,
    extract_cert_spki_sha256,
    gas_limits_from_env,
    guard_connection,
    verify_dcap_tdx_attestation,
    verify_provider_tls_attestation,
)
from timp.gpu_verification import verify_gpu_evidence
from timp.registry import (
    FULL_MEASUREMENT_CHAIN_IDS,
    TDX_REGISTERS,
    ProviderEntry,
    ProviderRegistry,
)

_LOG = logging.getLogger(__name__)

PROVIDER_SLOT = "@PROVIDER@"
RATES_SLOT = "@RATES@"
_PLATFORM_REGISTERS = ("mrtd", "rtmr0", "rtmr1", "rtmr2")

# Every buyer uses the hash of the same recent block as its challenge, so a provider can answer all
# of them with one report. The hash was unknown before that block, which proves the report is recent.
EPOCH_BLOCKS = 150
_EPOCH_LAG = 20

PAGE_SIZE = 100
MAX_LISTINGS = 20_000
WAVE = 16  # Doubles while too few machines pass, so that slow fakes delay a search less.
MAX_WAVE = 64
MAX_PROBES = 1_000
SEARCH_SECONDS = 120.0
KNOWN_GOOD_SLOTS = 5
WANT_QUALIFIED = 3
PROBE_SECONDS = 10.0
RECHECK_SECONDS = 300.0
FULL_SEARCH_SECONDS = 3_600.0
MIN_SEARCH_INTERVAL = 5.0
MAX_COOLDOWN = 3_600.0
KNOWN_COOLDOWN = 60.0
MISMATCH_SECONDS = 600.0
PAYEE_FAILURE_SECONDS = 86_400.0
DRAIN_POLL_SECONDS = 3.0
BLOCKLIST_SECONDS = 60.0
BLOCKLIST_TIMEOUT = 5.0
MAX_BLOCKLIST_AGE = 600.0  # While the blockchain node fails, an earlier answer is good for this long.
DEFAULT_MAX_PRICE = 100_000_000  # Also the default in `TimpConfig`.

_LISTING = {
    "name": "listing",
    "type": "tuple",
    "components": [
        {"name": "provider", "type": "address"},
        {"name": "paidUntil", "type": "uint64"},
        {"name": "unlockAt", "type": "uint64"},
        {"name": "bond", "type": "uint128"},
        {"name": "model", "type": "bytes32"},
        {"name": "rates", "type": "uint32[4]"},
        {"name": "url", "type": "bytes"},
    ],
}


def _fn(name: str, inputs: Sequence[tuple[str, str]], outputs: Sequence[Any] = (), view: bool = False) -> dict[str, Any]:
    return {
        "type": "function",
        "name": name,
        "stateMutability": "view" if view else "nonpayable",
        "inputs": [{"name": n, "type": t} for n, t in inputs],
        "outputs": [o if isinstance(o, dict) else {"name": "", "type": o} for o in outputs],
    }


MARKET_ABI: list[dict[str, Any]] = [
    _fn("register", [("model", "bytes32"), ("rates", "uint32[4]"), ("url", "bytes"), ("bond", "uint128")], ["uint256"]),
    _fn("update", [("id", "uint256"), ("rates", "uint32[4]"), ("url", "bytes")]),
    _fn("renew", [("id", "uint256")]),
    _fn("raise", [("id", "uint256"), ("bond", "uint128"), ("maxFee", "uint256")]),
    _fn("raiseFee", [("id", "uint256"), ("bond", "uint128")], ["uint256"], view=True),
    _fn("setDailyKey", [("key", "address")]),
    _fn("dailyKeyOf", [("owner", "address")], ["address"], view=True),
    _fn("exit", [("id", "uint256")]),
    _fn("prune", [("id", "uint256")]),
    _fn("withdraw", [("id", "uint256"), ("to", "address")]),
    _fn("get", [("id", "uint256")], [_LISTING], view=True),
    _fn("count", [("model", "bytes32")], ["uint256"], view=True),
    _fn("feeFor", [("bond", "uint128")], ["uint256"], view=True),
    _fn("minBond", [], ["uint128"], view=True),
    _fn("token", [], ["address"], view=True),
    _fn(
        "page",
        [("model", "bytes32"), ("start", "uint256"), ("limit", "uint256")],
        [{"name": "out", "type": "tuple[]", "components": [{"name": "id", "type": "uint256"}, _LISTING]}],
        view=True,
    ),
]
BLOCKLIST_ABI = [
    _fn("blockSoftware", [("ids", "bytes32[]")]),
    _fn("areBlocked", [("ids", "bytes32[]")], ["bool[]"], view=True),
]
# Plain text for each error of the contract. Without it, people see only a hexadecimal code.
_CONTRACT_ERRORS = {
    "InvalidListing": "the contract refused this model or address",
    "BondTooSmall": "the bond is below the market's minimum",
    "NotProvider": "this key does not own that listing, or its bond has already been withdrawn",
    "NotActive": "that listing does not exist or has left the market",
    "FeeTooHigh": "somebody has just renewed that listing, so the raise must pay for more time; nothing was paid; "
    "see the new date with `show`, then try again",
    "Expired": "the fee of that listing ran out; `renew` it first",
    "NotExpired": "that listing can only be removed 14 days after it expires",
    "TooEarly": "that listing is already paid more than 30 days ahead",
    "BondLocked": "the bond is locked until 7 days after the listing leaves the market",
    "TransferFailed": "the token transfer failed; check the USDC balance and the receiving address",
}
_TOKEN_ABI = [
    _fn("approve", [("spender", "address"), ("amount", "uint256")], ["bool"]),
    _fn("allowance", [("owner", "address"), ("spender", "address")], ["uint256"], view=True),
    _fn("balanceOf", [("owner", "address")], ["uint256"], view=True),
]


def model_key(name: str) -> bytes:
    return keccak(text=name)


# ---------------------------------------------------------------------------
# Challenge shared by all buyers
# ---------------------------------------------------------------------------


def epoch_nonces(w3: Any) -> list[bytes]:
    """Return the current shared challenge, then its neighbours.

    A provider accepts all of them, because its node may be some blocks ahead of or behind the buyer's.
    """
    head = int(w3.eth.block_number)
    current = max(0, (head - _EPOCH_LAG) // EPOCH_BLOCKS * EPOCH_BLOCKS)
    numbers = [n for n in (current, current - EPOCH_BLOCKS, current + EPOCH_BLOCKS) if 0 <= n <= head]
    return [bytes(w3.eth.get_block(n)["hash"]) for n in numbers]


# ---------------------------------------------------------------------------
# Connecting to an address chosen by a stranger
# ---------------------------------------------------------------------------


_HOST = re.compile(r"(?=.{1,186}\Z)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
_UNROUTABLE_V6 = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "::/96", "::ffff:0:0:0/96", "fec0::/10")]


def clean_url(url: str) -> str:
    """Accept only `https://host[:port]`, in one canonical spelling."""
    if not isinstance(url, str) or not url.isascii() or not url.startswith("https://"):
        raise ValueError("provider URL must be plain https://host[:port]")
    authority = url[len("https://") :].removesuffix("/").lower()
    host, colon, port = authority.partition(":")
    if not _HOST.fullmatch(host) or ".." in host:
        raise ValueError("provider URL must be plain https://host[:port]")
    if not colon:
        return f"https://{host}"
    if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65_535:
        raise ValueError("provider URL has an invalid port")
    return f"https://{host}" if port == "443" else f"https://{host}:{port}"


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif any(ip in network for network in _UNROUTABLE_V6):
            return False
    return ip.is_global and not ip.is_multicast


class _GuardedDial:
    """Open one connection to a public address and cut it off after a fixed total time.

    It connects to the exact address that it checked, so a DNS answer that changes later does not
    matter. Ordinary socket timeouts restart on every byte, and DNS lookups have no timeout.
    """

    def __init__(self, seconds: float, allow_private: bool) -> None:
        self._deadline = time.monotonic() + seconds
        self._allow_private = allow_private
        self._timers: list[threading.Timer] = []
        self._handles: list[socket.socket] = []

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("provider check timed out")
        return remaining

    def _resolve(self, host: str, port: int) -> list[str]:
        answers: queue.Queue[Any] = queue.Queue()

        def lookup() -> None:
            try:
                answers.put(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
            except OSError as exc:
                answers.put(exc)

        threading.Thread(target=lookup, daemon=True).start()
        try:
            answer = answers.get(timeout=self._remaining())
        except queue.Empty:
            raise TimeoutError("provider name lookup timed out") from None
        if isinstance(answer, OSError):
            raise answer
        return list(dict.fromkeys(str(item[4][0]) for item in answer))[:3]

    def __call__(self, address: tuple[str, int], *_args: Any, **_kwargs: Any) -> socket.socket:
        host, port = address
        error = OSError("provider name has no address")
        for ip in self._resolve(host, port):
            if not self._allow_private and not _is_public(ip):
                error = OSError("provider address is not public")
                continue
            try:
                return self._watch(socket.create_connection((ip, port), self._remaining()))
            except OSError as exc:
                error = exc
        raise error

    def _watch(self, sock: socket.socket) -> socket.socket:
        try:
            # TLS takes over `sock`, so the timer needs its own handle on the connection.
            handle = sock.dup()
        except OSError:
            sock.close()
            raise
        self._handles.append(handle)
        timer = threading.Timer(max(0.0, self._deadline - time.monotonic()), self._cut, [handle])
        timer.daemon = True
        self._timers.append(timer)
        timer.start()
        return sock

    @staticmethod
    def _cut(handle: socket.socket) -> None:
        try:
            handle.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def close(self) -> None:
        for timer in self._timers:
            timer.cancel()
        for handle in self._handles:
            handle.close()


# ---------------------------------------------------------------------------
# Policy: what this buyer accepts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AttestedTerms:
    """What the machine's own measured configuration says."""

    model: str
    provider: str
    rates: tuple[int, int, int, int]
    registers: Mapping[str, str]
    meter: str
    tls_spki: str
    version: str = ""  # Which of the approved versions, such as "1 of 2".
    approvals: frozenset[bytes] = frozenset()  # The entries of the policy that this machine relies on.


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("configuration document has duplicate keys")
    return out


def measured_compose_hash(raw_events: Any, rtmr3: str) -> str:
    """Replay the boot log into RTMR3 and return the configuration hash it holds.

    Uses dstack's V1 runtime event digest (dstack/cc-eventlog/src/runtime_events.rs). Any other
    format fails the replay.
    """
    events = json.loads(raw_events) if isinstance(raw_events, str) else raw_events or []
    register = bytes(48)
    compose_hash: str | None = None
    booted = False
    for event in events:
        if event.get("imr") != 3:
            continue
        name, payload = str(event["event"]), bytes.fromhex(event["event_payload"])
        if ":" in name:
            raise ValueError("event log has an ambiguous event name")
        preimage = (0x08000001).to_bytes(4, "little") + b":" + name.encode() + b":" + payload
        register = hashlib.sha384(register + hashlib.sha384(preimage).digest()).digest()
        booted = booted or name == "system-ready"
        if name == "compose-hash" and not booted:
            if compose_hash is not None:
                raise ValueError("event log has two compose-hash events")
            compose_hash = payload.hex()
    if register.hex() != rtmr3:
        raise ValueError("the event log does not reproduce RTMR3")
    if compose_hash is None:
        raise ValueError("the event log has no compose-hash event")
    return compose_hash


def _require_empty_start(model: str, app_compose: Mapping[str, Any]) -> None:
    """Refuse to approve a configuration in which something from an earlier boot could survive.

    dstack measures the configuration, not the data disk, and Docker restarts containers found on
    that disk. Its owner could otherwise plant one, then start the approved software next to it.
    """
    needed = {
        # A string "3" makes dstack versions that ignore `requirements` refuse to start.
        "manifest_version": "3",
        # A random disk key. With a key service, whoever runs that service could open the disk.
        "key_provider": "none",
        # Some names, such as COMPOSE_FILE, change what dstack runs.
        "allowed_envs": [],
    }
    requirements = app_compose.get("requirements") or {}
    if any(app_compose.get(k) != v for k, v in needed.items()) or requirements.get("ephemeral_data_disk") is not True:
        raise ValueError(
            f"approved app_compose for {model!r} must set manifest_version \"3\", key_provider \"none\", "
            "an empty allowed_envs and requirements.ephemeral_data_disk"
        )


def _difference(text: str, compose: str, approved: Mapping[str, Any], doc: Mapping[str, Any]) -> str:
    """Name the first thing that an honest operator has to fix. The check itself does not use this."""
    for number, (want, got) in enumerate(zip(text.splitlines(), compose.strip("\n").splitlines()), 1):
        if want != got and PROVIDER_SLOT not in want and RATES_SLOT not in want:
            return f"compose line {number} is {got.strip()[:120]!r}, approved is {want.strip()[:120]!r}"
    for name in sorted({*approved, *doc}):
        if json.dumps(approved.get(name)) != json.dumps(doc.get(name)):
            return f"setting {name!r} differs"
    return "the payee, the prices or the length of the compose file differ"


class NotListedError(ValueError):
    """The machine is genuine, but no listing matches it. That is the lister's fault, not the machine's."""


def approval_id(item: Mapping[str, Any]) -> bytes:
    """Name one entry of a policy for `SoftwareBlocklist`. Equal entries of different policies have one name."""
    return hashlib.sha256(json.dumps(item, sort_keys=True).encode()).digest()


def read_blocked(w3: Any, blocklist: str, ids: Sequence[bytes]) -> frozenset[bytes]:
    contract = w3.eth.contract(address=blocklist, abi=BLOCKLIST_ABI)
    return frozenset(i for i, blocked in zip(ids, contract.functions.areBlocked(ids).call(), strict=True) if blocked)


class MarketPolicy:
    """The software, hardware and GPUs that one buyer accepts.

    JSON fields:
      chain_id, contract   the payment contract the approved software must use
      models               {name: {"compose": text with @PROVIDER@ and @RATES@, "app_compose": {...}}},
                           or a list of such versions for a name, the newest first
      platforms            [{"mrtd", "rtmr0", "rtmr1", "rtmr2"}], each approved as a set
      gpus                 [{"hwmodel", "driver_version", "vbios_version"}], required on Base mainnet
      ppids                optional list of accepted processor IDs
      min_bond             optional, micro-USDC
      blocklist            SoftwareBlocklist contract that can end an approval of this file, required on Base mainnet
      allow_private_hosts  local testing only, refused on Base mainnet
    """

    def __init__(self, data: Mapping[str, Any]) -> None:
        known = {"chain_id", "contract", "models", "platforms", "gpus", "ppids", "min_bond", "blocklist", "allow_private_hosts"}
        if set(data) - known:
            raise ValueError(f"unknown market policy fields: {sorted(set(data) - known)}")
        self.chain_id = int(data["chain_id"])
        self.contract = to_checksum_address(data["contract"])
        self.min_bond = int(data.get("min_bond", 0))
        self.blocklist = to_checksum_address(data["blocklist"]) if "blocklist" in data else None
        self.allow_private_hosts = data.get("allow_private_hosts", False) is True
        self.gpus = [dict(g) for g in data.get("gpus", [])]
        # An empty list must not read as "no restriction".
        self.ppids = None if data.get("ppids") is None else {str(p).lower().removeprefix("0x") for p in data["ppids"]}
        self.platforms = [
            {r: str(p[r]).lower().removeprefix("0x") for r in _PLATFORM_REGISTERS} for p in data["platforms"]
        ]
        if not self.platforms or any(not re.fullmatch(r"[0-9a-f]{96}", v) for p in self.platforms for v in p.values()):
            raise ValueError("market policy needs at least one platform with four 48-byte registers")
        if any(set(g) != {"hwmodel", "driver_version", "vbios_version"} for g in self.gpus):
            raise ValueError("each market policy GPU needs hwmodel, driver_version and vbios_version")
        if self.chain_id in FULL_MEASUREMENT_CHAIN_IDS and (not self.gpus or self.allow_private_hosts):
            raise ValueError("a mainnet market policy must check GPUs and refuse private addresses")
        if self.chain_id in FULL_MEASUREMENT_CHAIN_IDS and self.blocklist is None:
            raise ValueError("a mainnet market policy must name a blocklist, so that broken software can be stopped")

        # What each entry of this file is called in the blocklist.
        self.approvals = {approval_id(p): f"platform {p['mrtd'][:16]}..." for p in self.platforms}
        self.approvals |= {approval_id(g): f"GPU {g['hwmodel']}, driver {g['driver_version']}" for g in self.gpus}
        self.models: dict[str, list[tuple[re.Pattern[str], str, str, bytes]]] = {}
        versions = [
            (name, version)
            for name, model in data["models"].items()
            for version in (model if isinstance(model, list) else [model])
        ]
        for name, model in versions:
            text = model["compose"].strip("\n")
            _require_empty_start(name, model["app_compose"])
            if text.count(PROVIDER_SLOT) != 1 or text.count(RATES_SLOT) != 1:
                raise ValueError(f"approved compose for {name!r} needs one {PROVIDER_SLOT} and one {RATES_SLOT}")
            if 'TIMP_EPHEMERAL_KEYS: "1"' not in text:
                raise ValueError(f"approved compose for {name!r} must set TIMP_EPHEMERAL_KEYS to 1")
            pattern = (
                re.escape(text)
                .replace(re.escape(PROVIDER_SLOT), "(?P<provider>0x[0-9a-fA-F]{40})")
                .replace(re.escape(RATES_SLOT), "(?P<rates>[0-9]{1,10}(?:,[0-9]{1,10}){3})")
            )
            approved = json.dumps(model["app_compose"], sort_keys=True)
            name_in_blocklist = approval_id({"compose": text, "app_compose": model["app_compose"]})
            self.models.setdefault(name, []).append((re.compile(pattern), approved, text, name_in_blocklist))
            self.approvals[name_in_blocklist] = f"{name}, version {len(self.models[name])}"
        if set(self.models) != set(data["models"]) or not self.models:
            raise ValueError("market policy approves no models, or no version of one")

    @classmethod
    def load(cls, path: str | Path) -> MarketPolicy:
        try:
            return cls(json.loads(Path(path).expanduser().read_text("utf-8")))
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f"market policy {path} is incomplete or malformed: {exc}") from exc

    def require_tools(self) -> None:
        """Without these every machine would fail, and each would be remembered as bad."""
        if importlib.util.find_spec("dcap_qvl") is None:
            raise ValueError("the open market needs dcap-qvl: pip install 'timp-protocol[dcap]'")
        if self.gpus and shutil.which("nvattest") is None:
            raise ValueError("this market policy checks GPUs, which needs NVIDIA's nvattest on PATH")

    def _match_software(self, app_compose: str) -> tuple[str, str, tuple[int, int, int, int], str, bytes]:
        doc = json.loads(app_compose, object_pairs_hook=_no_duplicates)
        compose = doc.pop("docker_compose_file")
        if not isinstance(doc.pop("name", ""), str):
            raise ValueError("configuration name must be text")
        # Compared as text because Python treats 1 and true as equal.
        rest = json.dumps(doc, sort_keys=True)
        difference = ""
        for name, versions in self.models.items():
            for number, (pattern, approved, text, approval) in enumerate(versions, 1):
                match = pattern.fullmatch(compose.strip("\n"))
                if match and rest == approved:
                    r = [int(v) for v in match["rates"].split(",")]
                    version = f"{number} of {len(versions)}"
                    return name, to_checksum_address(match["provider"]), (r[0], r[1], r[2], r[3]), version, approval
                difference = difference or _difference(text, compose, json.loads(approved), doc)
        raise ValueError(f"the machine does not run approved software: {difference}")

    def appraise(self, report: Mapping[str, Any], nonce: bytes, meter: str, tls_spki: str) -> AttestedTerms:
        """Check everything about one machine. Raises unless it may be trusted with a prompt.

        `tls_spki` must come from the live connection that returned `report`.
        """
        quote = _decode_quote_bytes(report.get("tdx_quote"))
        if quote is None:
            raise ValueError("report has no Intel TDX quote")
        parsed = _parse_tdx_quote_body(quote)
        registers = {r: str(parsed[r]).lower() for r in TDX_REGISTERS}
        platform = {r: registers[r] for r in _PLATFORM_REGISTERS}
        if platform not in self.platforms:
            found = ", ".join(f"{r} {registers[r]}" for r in _PLATFORM_REGISTERS)
            raise ValueError(f"the machine's platform is not approved; it reports, not verified yet: {found}")
        body = quote[48:] if parsed["version"] == 4 else quote[54:]
        if body[120] != 0:
            raise ValueError("the machine runs in a debug mode that lets its owner read memory")

        app_compose = report.get("app_compose")
        if not isinstance(app_compose, str):
            raise ValueError("report has no configuration document")
        measured = measured_compose_hash(report.get("event_log"), registers["rtmr3"])
        if not secrets.compare_digest(measured, hashlib.sha256(app_compose.encode()).hexdigest()):
            raise ValueError("the boot log does not measure this configuration document")
        model, provider, rates, version, approval = self._match_software(app_compose)

        # Signature last: it needs network access, so junk is rejected before reaching it.
        verified = verify_dcap_tdx_attestation(
            dict(report), nonce, meter, tls_spki, expected_measurements={r: [v] for r, v in registers.items()}
        )
        if self.ppids is not None:
            ppid = getattr(verified, "ppid", b"")
            if (ppid if isinstance(ppid, str) else bytes(ppid).hex()).lower() not in self.ppids:
                raise ValueError("the machine's processor is not on this buyer's list")
        approvals = {approval, approval_id(platform)}
        if self.gpus:
            approvals.add(approval_id(self._check_gpu(report, nonce, meter, tls_spki)))
        return AttestedTerms(
            model, provider, rates, registers, to_checksum_address(meter), tls_spki, version, frozenset(approvals)
        )

    def _check_gpu(self, report: Mapping[str, Any], nonce: bytes, meter: str, tls_spki: str) -> dict[str, Any]:
        spki = bytes.fromhex(tls_spki.removeprefix("0x"))
        last: Exception | None = None
        for profile in self.gpus:
            try:
                verify_gpu_evidence(report, nonce, meter, spki, {**profile, "ueid": "*"})
                return profile
            except ValueError as exc:
                last = exc
        raise ValueError(f"the machine's GPU was refused: {last}")

    def verifier(self, w3: Any) -> Callable[..., None]:
        """Return this policy as the `attestation_verifier` used by `TimpClient`."""

        def verify(report: dict[str, Any], nonce: bytes, meter: str, tls_spki: str) -> None:
            self.appraise(report, nonce, meter, tls_spki)

        verify.pinned_registers = frozenset(TDX_REGISTERS)  # type: ignore[attr-defined]
        verify._timp_policy = (  # type: ignore[attr-defined]
            sorted(a.hex() for a in self.approvals),
            None if self.ppids is None else sorted(self.ppids),
        )
        verify.shared_nonce = lambda: epoch_nonces(w3)[0]  # type: ignore[attr-defined]
        verify.dial = self.dial  # type: ignore[attr-defined]
        return verify

    def dial(self, seconds: float) -> _GuardedDial:
        return _GuardedDial(seconds, self.allow_private_hosts)

    def check_machine(self, url: str, nonce: bytes) -> AttestedTerms:
        """Contact `url` and appraise the machine that answers."""
        found: list[AttestedTerms] = []

        def verify(report: dict[str, Any], challenge: bytes, meter: str, tls_spki: str) -> None:
            found.append(self.appraise(report, challenge, meter, tls_spki))

        verify.dial = self.dial  # type: ignore[attr-defined]
        verify_provider_tls_attestation(
            clean_url(url), timeout=PROBE_SECONDS, nonce=nonce, attestation_verifier=verify
        )
        return found[0]


# ---------------------------------------------------------------------------
# Listings
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Listing:
    id: int
    provider: str
    paid_until: int
    unlock_at: int
    bond: int
    model: bytes
    rates: tuple[int, int, int, int]
    url: str

    @classmethod
    def from_chain(cls, listing_id: int, raw: Sequence[Any]) -> Listing:
        return cls(
            int(listing_id),
            to_checksum_address(raw[0]),
            int(raw[1]),
            int(raw[2]),
            int(raw[3]),
            bytes(raw[4]),
            (int(raw[5][0]), int(raw[5][1]), int(raw[5][2]), int(raw[5][3])),
            bytes(raw[6]).decode("ascii", "replace"),  # clean_url refuses the replacement character
        )


def read_listings(
    w3: Any, market: str, model: str, ids: Sequence[int] | None = None, *, expired: bool = False, sample: bool = True
) -> list[Listing]:
    """Read current listings for `model` at one block. `ids` reads only those. Skips expired ones by default.

    A very long list is only sampled, unless `sample` is false.
    """
    contract = w3.eth.contract(address=to_checksum_address(market), abi=MARKET_ABI)
    block = w3.eth.get_block("latest")
    at = {"block_identifier": block["number"]}
    key = model_key(model)
    if ids is not None:
        found = [Listing.from_chain(i, contract.functions.get(i).call(**at)) for i in ids]
    else:
        total = int(contract.functions.count(key).call(**at))
        starts = list(range(0, total, PAGE_SIZE))
        if sample and total > MAX_LISTINGS:
            # A random sample, so that filling the front of the list does not hide the rest.
            starts = secrets.SystemRandom().sample(starts, MAX_LISTINGS // PAGE_SIZE)
        with ThreadPoolExecutor(8) as pool:
            pages = pool.map(lambda s: contract.functions.page(key, s, PAGE_SIZE).call(**at), starts)
            found = [Listing.from_chain(i, raw) for page in pages for i, raw in page]
    return [
        x for x in found if x.model == key and x.unlock_at == 0 and (expired or x.paid_until >= block["timestamp"])
    ]


def contact_order(groups: Mapping[str, Sequence[Listing]]) -> list[str]:
    """Alternate the largest bonds with a bond-weighted shuffle.

    Hiding a provider from the first half takes many listings that each outbond it. The shuffle
    gives small providers a chance. Either alone is weaker: many small fakes fill a shuffle, and
    a strict ranking never reaches newcomers.
    """
    shuffled = bond_order(groups)
    largest = sorted(shuffled, key=lambda url: -sum(item.bond for item in groups[url]))
    return list(dict.fromkeys(url for pair in zip(largest, shuffled) for url in pair))


def bond_order(groups: Mapping[str, Sequence[Listing]]) -> list[str]:
    """Shuffle URLs with weight proportional to total bond."""
    rng = secrets.SystemRandom()
    keys = {
        url: -math.log(1.0 - rng.random()) / max(1, sum(item.bond for item in listings))
        for url, listings in groups.items()
    }
    return sorted(keys, key=keys.__getitem__)


def _advert(url: str, listings: Sequence[Listing]) -> Any:
    return url, frozenset((item.id, item.provider, item.rates) for item in listings)


class _History:
    """What this buyer has seen from each address. Local only: shared ratings can be faked."""

    def __init__(self, path: str) -> None:
        self._lock = threading.Lock()
        try:
            self._db = self._open(path)
        except (sqlite3.DatabaseError, OSError) as exc:
            # Only a cache. It must not keep the client, and with it `reclaim`, from starting.
            _LOG.warning("starting without the market history in %s: %s", path, exc)
            self._db = self._open(":memory:")

    @staticmethod
    def _open(path: str) -> sqlite3.Connection:
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(path, timeout=30.0, isolation_level=None, check_same_thread=False)
        try:
            # `url` also holds "meter:0x..." and "payee:0x...", see `MarketRegistry.provider_failed`.
            db.execute(
                "CREATE TABLE IF NOT EXISTS peers (url TEXT PRIMARY KEY, last_ok REAL NOT NULL DEFAULT 0, "
                "failures INTEGER NOT NULL DEFAULT 0, retry_at REAL NOT NULL DEFAULT 0, listing INTEGER)"
            )
        except BaseException:
            db.close()
            raise
        return db

    def _run(self, query: str, values: Sequence[Any] = ()) -> list[Any]:
        """Never raise: a full disk must not cost the buyer an answer that it has paid for."""
        try:
            return self._db.execute(query, values).fetchall()
        except sqlite3.Error as exc:
            _LOG.warning("market history is not available: %s", exc)
            return []

    def get(self, url: str) -> tuple[float, int, float]:
        with self._lock:
            rows = self._run("SELECT last_ok, failures, retry_at FROM peers WHERE url = ?", (url,))
        return rows[0] if rows else (0.0, 0, 0.0)

    def passed(self, url: str, listing_id: int) -> None:
        """Remember which listing led to a machine that passed, so a flood of others cannot hide it."""
        with self._lock:
            self._run(
                "INSERT INTO peers (url, listing) VALUES (?, ?) ON CONFLICT(url) DO UPDATE SET listing = excluded.listing",
                (url, listing_id),
            )

    def known_listings(self) -> list[int]:
        """Those that this buyer has used come first, because passing the check costs a flood little."""
        with self._lock:
            rows = self._run(
                "SELECT listing FROM peers WHERE listing IS NOT NULL "
                "ORDER BY last_ok = 0, failures, last_ok DESC LIMIT 20"
            )
            return [int(row[0]) for row in rows]

    def succeeded(self, url: str) -> None:
        with self._lock:
            self._run(
                "INSERT INTO peers (url, last_ok) VALUES (?, ?) ON CONFLICT(url) DO UPDATE SET "
                "last_ok = excluded.last_ok, failures = 0, retry_at = 0",
                (url, time.time()),
            )

    def failed(self, url: str, restarted: bool = False, limit: float = MAX_COOLDOWN) -> float:
        """Record a failure and return how long to leave this address alone.

        One restart is normal and needs no wait. It still counts, so changing keys on every
        request ranks a provider last.
        """
        with self._lock:
            rows = self._run("SELECT failures FROM peers WHERE url = ?", (url,))
            failures = min(20, (rows[0][0] if rows else 0) + 1)
            cooldown = 0.0 if restarted and failures == 1 else min(limit, 30.0 * 2**failures)
            self._run(
                "INSERT INTO peers (url, failures, retry_at) VALUES (?, ?, ?) ON CONFLICT(url) DO UPDATE SET "
                "failures = excluded.failures, retry_at = excluded.retry_at",
                (url, failures, time.time() + cooldown),
            )
        return cooldown

    def close(self) -> None:
        with self._lock:
            self._db.close()


class MarketRegistry(ProviderRegistry):
    """A provider registry whose entries are machines that this client has just checked."""

    open_market = True

    def __init__(
        self,
        w3: Any,
        market: str,
        policy: MarketPolicy,
        *,
        history_path: str = ":memory:",
        max_price: int = DEFAULT_MAX_PRICE,
    ) -> None:
        super().__init__()
        policy.require_tools()
        self.w3 = w3
        self.market = to_checksum_address(market)
        if not w3.eth.get_code(self.market):
            raise ValueError(f"there is no market contract at {self.market} on this chain")
        self.policy = policy
        self.max_price = max_price
        self.history = _History(history_path)
        self._search_lock = threading.Lock()
        self._searched: dict[str, float] = {}
        self._full_search: dict[str, float] = {}
        self._background: dict[str, threading.Thread] = {}
        # ponytail: these two are lost when the program ends. Move them to the history file if new
        # programs that start during a flood need them.
        self._mismatched: dict[Any, float] = {}
        self._unknown: set[str] = set()
        self._payees: dict[str, str] = {}  # Payee of each meter key that passed.
        self._approvals: dict[str, frozenset[bytes]] = {}  # What each of them relies on.
        self._blocked: frozenset[bytes] = frozenset()
        self._blocklist_lock = threading.Lock()
        # Every request may wait for this read, so a hanging node must not hold it for minutes.
        self._impatient = w3
        if isinstance(w3.provider, Web3.HTTPProvider):
            options = {**w3.provider.get_request_kwargs(), "timeout": BLOCKLIST_TIMEOUT}
            self._impatient = Web3(
                Web3.HTTPProvider(w3.provider.endpoint_uri, request_kwargs=options, exception_retry_configuration=None)
            )
        self._blocklist_read = self._blocklist_next = -math.inf
        self._left: set[str] = set()  # Meter keys of machines that restarted or are about to.
        self._named: set[str] = set()  # Checked only because a request named them. Others do not use them.
        self.last_search: dict[str, str] = {}  # What the last search for a model found, in words.
        self._faults = 0  # Since the last answer.
        self._proven_first = False

    def read_blocklist(self) -> frozenset[bytes]:
        """Return the entries of the policy that are blocked. Raises if that has been unknown for too long."""
        if self.policy.blocklist is None:
            return self._blocked
        with self._blocklist_lock:
            # The time of day, because the other clock stops while a laptop sleeps.
            now = time.time()
            too_old = not 0 <= now - self._blocklist_read <= MAX_BLOCKLIST_AGE
            if too_old or now >= self._blocklist_next:
                try:
                    # Nothing is ever unblocked, so a node that is behind cannot take a name back.
                    self._blocked |= read_blocked(self._impatient, self.policy.blocklist, list(self.policy.approvals))
                    self._blocklist_read = now
                except Exception as exc:
                    if too_old:
                        # This type says that no provider is at fault. The cause can hold the node's API key.
                        raise Web3Exception(
                            f"cannot read the software blocklist {self.policy.blocklist}, so nothing was sent to a provider: "
                            f"the connection to the blockchain node failed ({type(exc).__name__})"
                        ) from None
                    _LOG.warning("could not read the software blocklist: %s", type(exc).__name__)
                self._blocklist_next = time.time() + BLOCKLIST_SECONDS
            return self._blocked

    def drop_blocked(self) -> None:
        """Forget machines whose software was blocked, so that a new one is searched before money moves."""
        blocked = self.read_blocklist()
        with self._lock:
            kept = [e for e in self._entries if not self._approvals.get(str(e.expected_meter_address), blocked) & blocked]
            if len(kept) < len(self._entries):
                _LOG.warning("stopped using %d provider(s): their software was blocked", len(self._entries) - len(kept))
                self._entries = kept
                self._searched.clear()

    def require_not_blocked(self, url: str, meter: str) -> None:
        """Call this directly before a deposit, a payment authorization or a prompt."""
        if self.policy.blocklist is None:
            return
        blocked, meter = self.read_blocklist(), to_checksum_address(meter)
        if meter not in self._approvals:  # An earlier program chose this machine.
            try:
                nonce = epoch_nonces(self.w3)[0]
            except Exception as exc:  # Its text can hold the node's API key.
                raise Web3Exception(f"the connection to the blockchain node failed ({type(exc).__name__})") from None
            terms = self.policy.check_machine(url, nonce)
            if terms.meter != meter:
                raise ProviderRestartedError("the machine has restarted since this request was authorized")
            self._approvals[meter] = terms.approvals
        self._refuse_blocked(self._approvals[meter] & blocked)

    def _refuse_blocked(self, found: frozenset[bytes]) -> None:
        if found:
            names = "; ".join(self.policy.approvals[i] for i in found)
            raise BlockedSoftwareError(f"the publisher of the market policy has blocked what this machine runs: {names}")

    def select_providers(
        self, model: str | None = None, chain_id: int | None = None, require_gpu: bool = False
    ) -> list[ProviderEntry]:
        if model in self.policy.models:
            if not self._usable(model):
                with self._search_lock:
                    age = time.monotonic() - self._searched.get(model, -math.inf)
                    if not self._usable(model) and age >= MIN_SEARCH_INTERVAL:
                        # A provider that worked before answers at once. A whole search can take minutes.
                        known = self.history.known_listings()
                        found = self.search(model, known) if known else []
                        # A machine that is about to stop still passes. Do not settle for it alone.
                        if all(e.expected_meter_address in self._left for e in found):
                            found = self._search_all(model)
                        self._store(model, found)
            if self._usable(model):
                self._refresh_in_background(model)
        chosen = [e for e in super().select_providers(model, chain_id, require_gpu) if e.url not in self._named]
        if self._faults > 1:
            # Machines with a clean record fail one after another. Give every second request to those
            # that worked before, even if one fault put them behind the others.
            self._proven_first = not self._proven_first
            if self._proven_first:
                with self._lock:
                    proven = [e for e in self._entries if model in e.models and e.url not in self._named and self._proven(e.url)]
                proven.sort(key=lambda e: e.priority)
                chosen = proven + [e for e in chosen if e not in proven]
        return chosen

    def _proven(self, url: str) -> bool:
        return self.history.get(url)[0] > 0

    def _usable(self, model: str) -> bool:
        with self._lock:
            return any(
                model in e.models and e.url not in self._named and self.is_healthy(e.url) for e in self._entries
            )

    def _search_all(self, model: str) -> list[ProviderEntry]:
        found = self.search(model)
        self._full_search[model] = time.monotonic()
        return found

    def _store(self, model: str, found: list[ProviderEntry]) -> None:
        if found:  # Otherwise keep what we have: its keys are pinned, and it may work again.
            with self._lock:
                self._entries = [e for e in self._entries if model not in e.models] + found
                self._named -= {e.url for e in found}
        self._searched[model] = time.monotonic()

    def _refresh_in_background(self, model: str) -> None:
        """Check known providers again, or once an hour the whole market, while requests go on.

        The keys that we checked are pinned, so using them a little longer is safe.
        ponytail: a program that ends sooner never finishes the hourly search. It keeps using
        providers it knows. Save the time of the last search if that matters.
        """
        now = time.monotonic()
        full = now - self._full_search.get(model, -math.inf) > FULL_SEARCH_SECONDS
        interval = MIN_SEARCH_INTERVAL if self._faults > 1 else RECHECK_SECONDS
        if not full and now - self._searched.get(model, -math.inf) < interval:
            return

        def refresh() -> None:
            try:
                found = [] if full else self.search(model, self.history.known_listings())
                self._store(model, found or self._search_all(model))
            except Exception as exc:
                _LOG.warning("could not refresh the provider market: %s", exc)
                self._searched[model] = time.monotonic()
                if full:  # Try again after the next recheck interval, not at every request.
                    self._full_search[model] = time.monotonic() - FULL_SEARCH_SECONDS + RECHECK_SECONDS

        with self._lock:
            running = self._background.get(model)
            if running is None or not running.is_alive():
                self._background[model] = threading.Thread(target=refresh, daemon=True, name="timp-market-refresh")
                self._background[model].start()

    def check_url(self, model: str, url: str) -> ProviderEntry:
        url = clean_url(url)
        self.read_blocklist()
        listings = []
        for listing in read_listings(self.w3, self.market, model):
            if listing.bond < self.policy.min_bond:
                continue
            try:
                if clean_url(listing.url) == url:
                    listings.append(listing)
            except ValueError:
                continue
        if model not in self.policy.models or not listings:
            raise NotListedError(f"{url} has no market listing for model {model!r} with the bond that the policy asks for")
        entry = self._check(url, listings, epoch_nonces(self.w3)[0], model, resting=True, named=True)
        with self._lock:
            if all(e.url != url for e in self._entries):
                self._named.add(url)
            self._entries = [e for e in self._entries if e.url != url or model not in e.models] + [entry]
        return entry

    def search(self, model: str, ids: Sequence[int] | None = None) -> list[ProviderEntry]:
        """Contact a bounded number of listed machines and return those that pass every check."""
        self.read_blocklist()
        groups: dict[str, list[Listing]] = {}
        small = dear = 0
        self._refusal = ""
        for listing in read_listings(self.w3, self.market, model, ids):
            if listing.bond < self.policy.min_bond or max(listing.rates) > self.max_price:
                small += listing.bond < self.policy.min_bond
                dear += max(listing.rates) > self.max_price
                continue
            try:
                groups.setdefault(clean_url(listing.url), []).append(listing)
            except ValueError:
                continue

        now = time.time()
        seen = {url: self.history.get(url) for url in groups}
        every = contact_order(groups)
        started = time.monotonic()
        order = [
            url
            for url in every
            if seen[url][2] <= now and self._mismatched.get(_advert(url, groups[url]), 0.0) <= started
        ]
        left_alone = len(every) - len(order)
        known = sorted((u for u in order if seen[u][0] > 0), key=lambda u: (seen[u][1], -seen[u][0]))
        # Known providers go first but never fill the first wave, so newcomers still get a chance.
        first = known[:KNOWN_GOOD_SLOTS]
        order = (first + [url for url in order if url not in first])[:MAX_PROBES]

        nonce = epoch_nonces(self.w3)[0]
        patience = PROBE_SECONDS + (50.0 if self.policy.gpus else 5.0)
        found: list[ProviderEntry] = []
        give_up = time.monotonic() + SEARCH_SECONDS
        size = WAVE
        while order:
            wave, order = order[:size], order[size:]
            size = min(MAX_WAVE, size * 2)
            for url, entry in self._check_all(wave, groups, nonce, model, patience):
                if entry is None:
                    self._refused(url)
                # One machine under several names counts once, so failover reaches another machine.
                elif all(e.expected_meter_address != entry.expected_meter_address for e in found):
                    found.append(entry)
                else:
                    self._skip_for_now(url, groups[url])
            if len(found) >= WANT_QUALIFIED or time.monotonic() > give_up:
                break
        if not found or self._faults > 1:
            # Better than machines that fail: those that worked before, or that Intel's service could not judge.
            resting = [url for url in every if seen[url][2] > now and (seen[url][0] > 0 or url in self._unknown)]
            resting.sort(key=lambda url: seen[url][0] == 0)  # Anyone can send a quote that Intel does not know.
            for url, entry in self._check_all(resting[:WAVE], groups, nonce, model, patience, resting=True):
                if entry is not None:
                    found.append(entry)
        self.last_search[model] = (
            f"{len(groups)} addresses listed at an accepted price and bond, {len(found)} passed the check, "
            f"{left_alone} left alone for some minutes after an earlier check, "
            f"{dear} listings above the price limit, {small} below the bond that the policy asks for"
            + (f"; one refusal: {self._refusal}" if self._refusal and not found else "")
        )
        return found

    def _check_all(
        self, urls: Sequence[str], groups: Mapping[str, Sequence[Listing]], nonce: bytes, model: str, patience: float,
        *, resting: bool = False,
    ) -> list[tuple[str, ProviderEntry | None]]:
        """Check `urls` at the same time. None means refused. Stops soon after enough machines pass."""
        results: queue.Queue[tuple[str, ProviderEntry | Exception]] = queue.Queue()

        def work(url: str) -> None:
            try:
                results.put((url, self._check(url, groups[url], nonce, model, resting)))
            except Exception as exc:
                results.put((url, exc))

        for url in urls:
            # Daemon threads, so that a stuck check cannot keep the program from exiting.
            threading.Thread(target=work, args=(url,), daemon=True, name="timp-market").start()
        out: list[tuple[str, ProviderEntry | None]] = []
        waiting, passed, until = set(urls), set(), time.monotonic() + patience
        while waiting:
            try:
                url, result = results.get(timeout=max(0.0, until - time.monotonic()))
            except queue.Empty:
                break
            waiting.discard(url)
            if isinstance(result, ProviderEntry):
                out.append((url, result))
                passed.add(result.expected_meter_address)  # One machine may have several names.
                if len(passed) >= WANT_QUALIFIED:
                    until = min(until, time.monotonic() + 2.0)
                continue
            _LOG.info("market provider %s refused: %s", url, result)
            # A machine can put text into its error, so keep it short and printable.
            self._refusal = "".join(c for c in f"{url}: {result}"[:300] if c.isprintable())
            if isinstance(result, CollateralError):
                self._unknown.add(url)
            else:
                self._unknown.discard(url)
            if isinstance(result, (NotListedError, BlockedSoftwareError)):  # Not the machine's fault.
                self._skip_for_now(url, groups[url])
            else:
                out.append((url, None))
        if len(passed) < WANT_QUALIFIED:
            out += [(url, None) for url in waiting]
        return out

    def _refused(self, url: str) -> None:
        # This buyer's own network trouble looks the same, so do not drop a proven provider for long.
        self.history.failed(url, limit=KNOWN_COOLDOWN if self._proven(url) else MAX_COOLDOWN)

    def _skip_for_now(self, url: str, listings: Sequence[Listing]) -> None:
        """Do not contact the same advertisement again soon.

        Someone can list thousands of names for one genuine machine. None of them fails a check, so
        without this every search would contact all of them. A changed listing is contacted at once,
        and a name that worked before is never skipped.
        """
        if self.history.get(url)[0] == 0:
            now = time.monotonic()
            self._mismatched = {k: t for k, t in self._mismatched.items() if t > now} | {
                _advert(url, listings): now + MISMATCH_SECONDS
            }

    def _check(
        self, url: str, listings: Sequence[Listing], nonce: bytes, model: str, resting: bool = False,
        named: bool = False,
    ) -> ProviderEntry:
        terms = self.policy.check_machine(url, nonce)
        self._refuse_blocked(terms.approvals & self._blocked)
        if not resting and self.history.get(f"meter:{terms.meter}")[2] > time.time():
            raise ValueError("this machine failed recently under another name")
        # The machine names its own payee and price. A copied listing never matches, and does not
        # count against the machine it was copied from.
        listing = next((i for i in listings if i.provider == terms.provider and i.rates == terms.rates), None)
        if listing is None or terms.model != model:
            raise NotListedError("no listing for this address matches the machine's own payee, price and model")
        if not named:
            self.history.passed(url, listing.id)
        self._payees[terms.meter] = terms.provider
        self._approvals[terms.meter] = terms.approvals
        _, payee_failures, retry_at = self.history.get(f"payee:{terms.provider}")
        spoiled_until = retry_at + PAYEE_FAILURE_SECONDS
        return ProviderEntry(
            provider_id=f"market:{listing.id}",
            url=url,
            models=[model],
            chain_id=self.policy.chain_id,
            contract_address=self.policy.contract,
            expected_tls_pubkey_sha256=terms.tls_spki,
            expected_meter_address=terms.meter,
            price_per_1m_input_micro_usdc=max(terms.rates[:2]),
            price_per_1m_output_micro_usdc=max(terms.rates[2:]),
            # The payee is measured, so neither a new name nor a restart gives a clean record. It is forgotten
            # after a day, because a thief with the payee's daily key can spoil it with a machine of its own.
            priority=max(self.history.get(url)[1], payee_failures if spoiled_until > time.time() else 0),
            **{f"expected_{r}": v for r, v in terms.registers.items()},
        )

    def provider_failed(self, entry: ProviderEntry, new_keys: bool = False) -> None:
        with self._lock:
            current = [e for e in self._entries if e.url == entry.url]
            if new_keys and all(e.expected_meter_address != entry.expected_meter_address for e in current):
                return  # Another request already noticed this restart.
            if new_keys:
                # Whatever we proved about this address no longer holds. Check again before the next use.
                self._entries = [e for e in self._entries if e.url != entry.url]
                self._left.add(str(entry.expected_meter_address))
                self._searched.clear()
        self._failed(entry.url, current, new_keys)

    def _failed(self, url: str, entries: Sequence[ProviderEntry], new_keys: bool = False) -> None:
        self._faults += 1
        cooldown = self.history.failed(clean_url(url), restarted=new_keys)
        for entry in entries:
            self.history.failed(f"payee:{self._payees.get(entry.expected_meter_address)}")
            if not new_keys:
                self.history.failed(f"meter:{entry.expected_meter_address}")
        super().mark_unhealthy(url, cooldown)

    def mark_unhealthy(self, url: str, ttl_s: float = 60.0) -> None:
        self._failed(url, [e for e in self.entries if e.url == url])

    def mark_healthy(self, url: str) -> None:
        self._faults = 0
        self.history.succeeded(clean_url(url))
        for entry in self.entries:
            if entry.url == url:
                self.history.succeeded(f"payee:{self._payees.get(entry.expected_meter_address)}")
                self.history.succeeded(f"meter:{entry.expected_meter_address}")
        super().mark_healthy(url)

    def close(self) -> None:
        self.history.close()


# ---------------------------------------------------------------------------
# `timp market ...`
# ---------------------------------------------------------------------------


def _send(w3: Any, key: str, call: Any) -> Any:
    account = Account.from_key(key)
    tx = call.build_transaction(
        {"from": account.address, "nonce": w3.eth.get_transaction_count(account.address, "pending")}
    )
    check_tx_fee(tx, *gas_limits_from_env())
    sent = w3.eth.send_raw_transaction(account.sign_transaction(tx).raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(sent, timeout=180)
    if receipt["status"] != 1:
        raise RuntimeError(f"transaction {Web3.to_hex(sent)} failed")
    return receipt


def _ask_machine(
    policy: MarketPolicy, url: str, tls_spki: str, method: str, path: str, *, body: Any = None, auth: str | None = None
) -> dict[str, Any]:
    """Send one request to a machine that passed `check_machine`, over that same TLS key only."""
    host, _, port = clean_url(url).removeprefix("https://").partition(":")
    conn = http.client.HTTPSConnection(host, int(port or 443), context=_build_pinned_ssl_context())
    dial = guard_connection(conn, policy, 3 * PROBE_SECONDS)
    headers = {"Content-Type": "application/json", **({"Authorization": auth} if auth else {})}
    try:
        conn.connect()
        peer = extract_cert_spki_sha256(conn.sock.getpeercert(binary_form=True) or b"")  # type: ignore[union-attr]
        if peer.hex() != tls_spki.removeprefix("0x"):
            raise TLSPinMismatchError("the machine shows another TLS key than the one that was checked")
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = conn.getresponse()
        text = _read_bounded(response, 65_536).decode("utf-8", "replace")
        if response.status != 200:
            raise RuntimeError(f"the machine answered HTTP {response.status}: {text[:300]}")
        return dict(json.loads(text))
    except (OSError, http.client.HTTPException) as exc:
        raise RuntimeError(f"no connection to the machine: {exc}") from exc
    finally:
        conn.close()
        dial.close()


def _drain(policy: MarketPolicy, url: str, terms: AttestedTerms, key: str, wait: bool) -> int:
    """Return 0 only when the machine can be stopped without losing a job."""
    message = encode_defunct(text=f"TIMP drain {terms.meter}")
    signature = Web3.to_hex(Account.sign_message(message, key).signature)
    state = _ask_machine(policy, url, terms.tls_spki, "POST", "/v1/drain", body={"signature": signature})
    failures, shown = 0, None
    while True:
        text = (
            f"Draining: {state['running_requests']} running, {state['unsettled_jobs']} unsettled jobs worth "
            f"{state['unsettled_micro_usdc']} micro-USDC."
        )
        if state["safe_to_stop"] is True:
            print("The machine takes no new work, and no job is left to settle. It is safe to stop it.")
            return 0
        if text != shown:
            print(text, flush=True)
            shown = text
        if not wait:
            print("Not safe to stop yet. Keep the keeper running, and use --wait.")
            return 1
        time.sleep(DRAIN_POLL_SECONDS)
        try:
            state = _ask_machine(policy, url, terms.tls_spki, "GET", "/v1/drain", auth=f"TIMP-Drain {signature}")
            failures = 0
        except TLSPinMismatchError:
            raise RuntimeError("the machine restarted before all jobs were settled") from None
        except RuntimeError:
            failures += 1
            if failures >= 10:
                raise


def _software(w3: Any, policy: MarketPolicy, to_block: Sequence[str]) -> int:
    if policy.blocklist is None:
        raise ValueError("this policy names no blocklist")
    names = {Web3.to_hex(i): name for i, name in policy.approvals.items()}
    if unknown := [i for i in to_block if i not in names]:
        raise ValueError(f"the policy approves nothing with the ID {unknown[0]}")
    if to_block:
        contract = w3.eth.contract(address=policy.blocklist, abi=BLOCKLIST_ABI)
        print("This cannot be undone. Every buyer whose policy approves these will stop using them:")
        for item in to_block:
            print(f"  {names[item]}")
        print(f"Send from the owner of the blocklist:\nTo: {policy.blocklist}\nValue: 0")
        print(f"Data: {contract.encode_abi('blockSoftware', [[Web3.to_bytes(hexstr=i) for i in to_block]])}")
        return 0
    blocked = {Web3.to_hex(i) for i in read_blocked(w3, policy.blocklist, list(policy.approvals))}
    for item, name in names.items():
        print(f"{item}\t{'BLOCKED' if item in blocked else 'approved'}\t{name}")
    return 0


def daily_key(w3: Any, market: str, owner: str) -> str:
    """The key that `owner` allows to do its daily work. The zero address if there is none."""
    contract = w3.eth.contract(address=to_checksum_address(market), abi=MARKET_ABI)
    return to_checksum_address(contract.functions.dailyKeyOf(owner).call())


def explain_error(exc: BaseException) -> str:
    """Turn a contract error code into a sentence."""
    text = str(exc)
    for name, meaning in _CONTRACT_ERRORS.items():
        if Web3.to_hex(keccak(text=f"{name}()")[:4]) in text:
            return meaning
    return text or type(exc).__name__


def _day(timestamp: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(timestamp))


def _days_left(item: Listing, now: int) -> str:
    return f"{(item.paid_until - now) // 86_400} days left"


def _runs_out(items: Sequence[Listing], now: int, days: int | None) -> bool:
    """Whether the owner must act: a listing left the market, or its fee ends within `days`."""
    return days is not None and (
        not items or any(item.unlock_at or item.paid_until < now + days * 86_400 for item in items)
    )


def _describe(item: Listing) -> str:
    try:
        url = clean_url(item.url)
    except ValueError:
        url = "(unsafe address)"
    return f"{item.id}\t{url}\t{','.join(map(str, item.rates))}\tbond {item.bond}\t{item.provider}"


def _payout_address(raw: str) -> str:
    """Money sent to a mistyped address is lost, and only an address with capital letters shows the mistake."""
    if not Web3.is_checksum_address(raw):
        raise ValueError(
            f"{raw} is not a checksummed address; copy it from your wallet with its capital and small letters, "
            "and check it for typing errors"
        )
    return raw


def _address(raw: str) -> str:
    """Refuse a mistyped address instead of correcting its checksum."""
    if not Web3.is_address(raw) or (raw != raw.lower() and not Web3.is_checksum_address(raw)):
        raise ValueError(f"{raw} is not a valid address; check it for typing errors")
    return to_checksum_address(raw)


def add_cli(subparsers: Any) -> None:
    parser = subparsers.add_parser("market", help="List, check and manage open-market providers.")
    actions = parser.add_subparsers(dest="action", required=True)

    def action(name: str, text: str, *, sends: bool = False, policy: bool = False) -> argparse.ArgumentParser:
        p = actions.add_parser(name, help=text)
        # SUPPRESS keeps a value that was given before the word `market`.
        p.add_argument("--rpc-url", default=argparse.SUPPRESS, help="Or TIMP_RPC_URL.")
        p.add_argument("--market", default=argparse.SUPPRESS, help="ProviderMarket address, or TIMP_MARKET_ADDRESS.")
        if policy:
            p.add_argument("--policy", default=argparse.SUPPRESS, help="Market policy file, or TIMP_MARKET_POLICY.")
        if sends:
            p.add_argument("--private-key-file", required=True, help="File with the private key that signs.")
        return p

    p = action("list", "Show listings for a model. Listings are not checked.")
    p.add_argument("model")
    p.add_argument("--owner", help="Only this provider's listings, expired ones included.")
    shown = action("show", "Show one listing: its state, expiry date and bond.")
    shown.add_argument("id", type=int)
    for warns in (p, shown):
        warns.add_argument(
            "--warn-days", type=int, metavar="N",
            help="Exit with code 1 if the fee ends within N days, or if there is no such listing any more. "
            "With several listings of one model, use `show ID` for each: `list` cannot miss a removed one.",
        )  # fmt: skip
    p = action("check", "Run every buyer check against a machine.", policy=True)
    p.add_argument("url")
    p = action("software", "Show what the policy approves, and what has been blocked since.", policy=True)
    p.add_argument("--block", nargs="+", metavar="ID", default=[], help="Print the transaction that blocks these.")
    p = action("register", "Check a machine, then list it.", sends=True, policy=True)
    p.add_argument("url")
    p.add_argument("--bond", type=int, required=True, help="Bond in micro-USDC, returned after you leave.")
    p = action("update", "Check a machine, then change a listing to match it.", sends=True, policy=True)
    p.add_argument("id", type=int)
    p.add_argument("url")
    for name, text in (
        ("renew", "Pay for 30 more days."),
        ("exit", "Leave the market now. Needs the owner's key."),
        ("prune", "Remove a listing that expired more than 14 days ago."),
    ):
        action(name, text, sends=True).add_argument("id", type=int)
    p = action(
        "raise",
        "Raise the bond of a current listing. The fee covers the added part for the time that is paid already, and "
        "for 30 days at least. If less than 30 days are left, `renew` first and lose nothing.",
        sends=True,
    )
    p.add_argument("id", type=int)
    p.add_argument("--bond", type=int, required=True, help="The new total bond in micro-USDC.")
    p.add_argument("--owner", help="Owner of the listing. Required with a daily key, because the bond will be the owner's.")
    p.add_argument("--pay-30-days", action="store_true", help="Raise now, although less than 29 days are left.")
    p = action(
        "daily-key",
        "Choose the key that may update and raise your listings and drain your machines. It cannot move bonds or "
        "earnings. Needs the owner's key.",
        sends=True,
    )
    p.add_argument("key", metavar="ADDRESS", help="Address of the daily key, or `none` to remove it.")
    p = action("drain", "Stop taking work, so that the machine can be restarted.", sends=True, policy=True)
    p.add_argument("url")
    p.add_argument("--wait", action="store_true", help="Return only when all jobs are settled.")
    p = action("collect", "Move settled earnings to your wallet.", sends=True)
    p.add_argument("--contract", default=argparse.SUPPRESS, help="DeliveryChannel address, or TIMP_CONTRACT_ADDRESS.")
    p.add_argument("--to", help="Address that receives the earnings. Default: the address of the key.")
    p = action("withdraw", "Take the bond back, 7 days after leaving.", sends=True)
    p.add_argument("id", type=int)
    p.add_argument("--to", help="Address that receives the bond. Default: the address of the key.")


def run_cli(args: argparse.Namespace) -> int:
    from timp.buyer import _read_secret_file

    needs = {"rpc_url": "TIMP_RPC_URL", "market": "TIMP_MARKET_ADDRESS"}
    if args.action in ("check", "software", "register", "update", "drain"):
        needs["policy"] = "TIMP_MARKET_POLICY"
    if args.action == "collect":
        needs["contract"] = "TIMP_CONTRACT_ADDRESS"
    for name, variable in needs.items():
        value = getattr(args, name, None) or os.environ.get(variable)
        if not value:
            raise ValueError(f"--{name.replace('_', '-')} or {variable} is required")
        setattr(args, name, value)
    w3 = Web3(Web3.HTTPProvider(args.rpc_url))
    chain = int(w3.eth.chain_id)
    market = _address(args.market)
    if not w3.eth.get_code(market):
        # A transaction to an empty address succeeds and does nothing.
        raise ValueError(f"there is no market contract at {market} on chain {chain}; check --market and --rpc-url")
    contract = w3.eth.contract(address=market, abi=MARKET_ABI)
    fns = contract.functions

    if args.action == "list":
        if args.warn_days is not None and not args.owner:
            raise ValueError("--warn-days needs --owner")
        now = w3.eth.get_block("latest")["timestamp"]
        if args.owner:
            owner = _address(args.owner)
            every = read_listings(w3, market, args.model, expired=True, sample=False)
            listings = [item for item in every if item.provider == owner]
        else:
            listings = read_listings(w3, market, args.model)
        for item in sorted(listings, key=lambda i: max(i.rates)):
            paid = f"paid until {_day(item.paid_until)}, {_days_left(item, now)}"
            print(f"{_describe(item)}\t{paid if item.paid_until >= now else f'EXPIRED {_day(item.paid_until)}'}")
        if not listings:
            print(f"No current listings for {args.model!r} on chain {chain}.", file=sys.stderr)
        return int(_runs_out(listings, now, args.warn_days))
    if args.action == "show":
        item = Listing.from_chain(args.id, fns.get(args.id).call())
        if not item.bond:
            raise ValueError(f"listing {args.id} does not exist, or its bond has been withdrawn")
        now = w3.eth.get_block("latest")["timestamp"]
        if item.unlock_at:
            state = f"left the market, bond can be withdrawn from {_day(item.unlock_at)}"
        elif item.paid_until < now:
            state = f"EXPIRED {_day(item.paid_until)}, buyers no longer see it, renew it to return"
        else:
            state = f"listed, paid until {_day(item.paid_until)}, {_days_left(item, now)}"
        daily = daily_key(w3, market, item.provider)
        print(f"{_describe(item)}\t{state}" + ("" if int(daily, 16) == 0 else f"\tdaily key {daily}"))
        return int(_runs_out([item], now, args.warn_days))

    terms: AttestedTerms | None = None
    policy: MarketPolicy | None = None
    if "policy" in needs:
        policy = MarketPolicy.load(args.policy)
        if chain != policy.chain_id:
            raise ValueError("the policy is for a different chain")
        if args.action == "software":
            return _software(w3, policy, args.block)
        terms = policy.check_machine(args.url, epoch_nonces(w3)[0])
        print(f"Passed every identity check: {terms.model}, payee {terms.provider}, prices {','.join(map(str, terms.rates))}")
        print(f"Software: approved version {terms.version} in the policy")
        # A machine with blocked software must still be drained and paid.
        if policy.blocklist and args.action != "drain":
            blocked = read_blocked(w3, policy.blocklist, sorted(terms.approvals))
            if blocked:
                names = "; ".join(policy.approvals[i] for i in blocked)
                raise ValueError(f"buyers no longer use this machine, because this was blocked: {names}")
        print(f"Keeper settings: meter {terms.meter}, TLS key {terms.tls_spki}")
        print(
            "These two change at every start. A restart erases unsettled earnings, so first run "
            "`timp market drain`."
        )
        if max(terms.rates) > DEFAULT_MAX_PRICE:
            print(f"Warning: buyers refuse prices above {DEFAULT_MAX_PRICE} unless they raise their limit.")
        if args.action == "check":
            print("After you list it, buy one answer: this check does not test its blockchain node or its model.")
            return 0

    key = _read_secret_file(str(Path(args.private_key_file).expanduser()), "private_key")
    me = Account.from_key(key).address
    if terms is not None and terms.provider != me:
        if daily_key(w3, market, terms.provider) != me:
            raise ValueError(f"the machine pays {terms.provider}, but this key is {me}, which is not its daily key")
        if args.action == "register":
            raise ValueError(f"only {terms.provider}, which the machine pays, can list it; a daily key cannot")

    if args.action == "drain":
        assert terms is not None and policy is not None
        return _drain(policy, args.url, terms, key, args.wait)

    if args.action == "daily-key":
        remove = args.key.lower() == "none"
        key_address = "0x" + "00" * 20 if remove else _payout_address(args.key)
        if key_address == me:
            raise ValueError(f"{me} is the owner's key itself; the daily key must be another one")
        if daily_key(w3, market, me) == key_address:
            print(f"Nothing to do: {me} already has {'no daily key' if remove else f'the daily key {key_address}'}.")
            return 0
        _send(w3, key, fns.setDailyKey(key_address))
        if remove:
            print(f"Done on chain {chain}: {me} has no daily key any more.")
        else:
            print(f"Done on chain {chain}: {key_address} may update and raise the listings of {me} and drain its machines.")
            print("It cannot take a bond or earnings. An earlier daily key has lost its rights.")
        return 0

    if args.action == "collect":
        from timp.recovery import DELIVERY_CHANNEL_ABI

        channels = w3.eth.contract(address=_address(args.contract), abi=DELIVERY_CHANNEL_ABI)
        if not w3.eth.get_code(channels.address):
            raise ValueError(f"there is no payment contract at {channels.address} on chain {chain}")
        to = _payout_address(args.to) if args.to else me
        if to == channels.address:
            raise ValueError(f"{to} is the payment contract itself; money sent there is lost. Give your wallet's address")
        earned = int(channels.functions.credit(me).call())
        if not earned:
            print(
                f"There are no settled earnings of {me} to collect. Run the keeper to settle finished jobs. "
                "Only the key of the payee can collect."
            )
            return 0
        _send(w3, key, channels.functions.withdrawTo(to))
        print(f"Done on chain {chain}: moved {earned} micro-USDC to {to}")
        return 0

    if args.action == "register":
        assert terms is not None and policy is not None
        least = max(int(fns.minBond().call()), policy.min_bond)
        if args.bond < least:
            raise ValueError(f"the bond must be at least {least} micro-USDC, or buyers will not see the listing")
        for item in read_listings(w3, market, terms.model, expired=True):
            if item.provider == me and item.url == clean_url(args.url):
                raise ValueError(f"this machine is already listing {item.id}; use `update`, `renew` or `raise`")
    elif args.action == "update":
        assert terms is not None
        item = Listing.from_chain(args.id, fns.get(args.id).call())
        if item.model not in (bytes(32), model_key(terms.model)):
            raise ValueError(f"listing {args.id} is for another model than {terms.model}; register a new listing")
        if item.bond and item.provider != terms.provider:
            raise ValueError(f"listing {args.id} belongs to {item.provider}, but the machine pays {terms.provider}")
    elif args.action == "raise":
        item = Listing.from_chain(args.id, fns.get(args.id).call())
        if not item.bond or item.unlock_at:
            raise ValueError(_CONTRACT_ERRORS["NotActive"])
        if me != item.provider and daily_key(w3, market, item.provider) != me:
            raise ValueError(f"listing {args.id} belongs to {item.provider}, and this key {me} is not its daily key")
        if me != item.provider and (not args.owner or _address(args.owner) != item.provider):
            raise ValueError(f"listing {args.id} and its bond belong to {item.provider}; if that is right, add --owner {item.provider}")
        if args.bond <= item.bond:
            raise ValueError(f"the bond is {item.bond} micro-USDC already; --bond is the new total and must be higher")
    if args.action in ("register", "renew", "raise"):
        if args.action == "raise":
            fee = int(fns.raiseFee(args.id, args.bond).call())
            cost = args.bond - item.bond + fee
            left = item.paid_until - w3.eth.get_block("latest")["timestamp"]
            if left < 29 * 86_400 and not args.pay_30_days:
                raise ValueError(
                    f"the fee of {fee} micro-USDC covers 30 days, but only {left // 86_400} full days are left; run `renew` "
                    "first to pay only for what you use, or add --pay-30-days"
                )
            print(f"This costs {cost} micro-USDC: {args.bond - item.bond} for the bond and at most {fee} for the fee.")
        else:
            bond = args.bond if args.action == "register" else int(fns.get(args.id).call()[3])
            cost = int(fns.feeFor(bond).call()) + (bond if args.action == "register" else 0)
        token = w3.eth.contract(address=fns.token().call(), abi=_TOKEN_ABI)
        balance = int(token.functions.balanceOf(me).call())
        if balance < cost:
            raise ValueError(f"this costs {cost} micro-USDC, but {me} has {balance}")
        if int(token.functions.allowance(me, contract.address).call()) < cost:
            _send(w3, key, token.functions.approve(contract.address, cost))
    if args.action == "register":
        assert terms is not None
        call = fns.register(model_key(terms.model), list(terms.rates), clean_url(args.url).encode(), args.bond)
    elif args.action == "update":
        assert terms is not None
        call = fns.update(args.id, list(terms.rates), clean_url(args.url).encode())
    elif args.action == "raise":
        call = fns["raise"](args.id, args.bond, fee)
    elif args.action == "withdraw":
        call = fns.withdraw(args.id, _payout_address(args.to) if args.to else me)
    else:
        call = getattr(fns, args.action)(args.id)
    receipt = _send(w3, key, call)
    listed = keccak(text="Listed(uint256,address,bytes32,uint128)")
    listing_id = getattr(args, "id", None)
    for log in receipt["logs"]:
        if log["address"] == contract.address and bytes(log["topics"][0]) == listed:
            listing_id = int.from_bytes(bytes(log["topics"][1]), "big")
    print(f"Done on chain {chain}: {args.action} listing {listing_id}, {Web3.to_hex(receipt['transactionHash'])}")
    # Read at the block of the transaction, because another node may not have it yet.
    item = Listing.from_chain(listing_id, fns.get(listing_id).call(block_identifier=receipt["blockNumber"]))
    if args.action in ("register", "renew"):
        print(f"Paid until {_day(item.paid_until)}. Renew before then.")
    elif args.action == "raise":
        print(f"The bond of {item.provider} is now {item.bond} micro-USDC.")
        print(f"Still paid until {_day(item.paid_until)}. From then on, 30 days cost {fns.feeFor(item.bond).call()} micro-USDC.")
    elif args.action in ("exit", "prune"):
        print(f"The bond can be withdrawn from {_day(item.unlock_at)}.")
    return 0
