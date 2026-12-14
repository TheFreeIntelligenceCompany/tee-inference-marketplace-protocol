"""Bounded buyer-side marker scan for sealed synthetic trial frames only.

This module accepts ciphertext frames, never decrypted prompt or completion
text. It is an offline qualification check and is not a privacy proof.
"""

import base64
import re
from typing import Any

from private_transport import (
    PRIVATE_DELTA_MAX_FRAGMENTS,
    validate_private_ciphertext,
)
from qwen_link import encode
from timp.wire import envelope_from_dict, envelope_to_dict


MAX_OBSERVATION_FRAMES = PRIVATE_DELTA_MAX_FRAGMENTS + 2
MAX_OBSERVATION_FRAME_BYTES = 131_072
MAX_OBSERVATION_TOTAL_BYTES = 8 * 1024 * 1024
_MARKER = re.compile(r"[0-9a-f]{32}\Z")
_ENVELOPE_FIELDS = {
    "channel", "ceiling", "valid_until", "voucher_sig", "receipt",
    "witness_sig", "encrypted", "release_key",
}
_RECEIPT_FIELDS = {"job", "counters", "package_hash", "release_hash"}
_COUNTER_FIELDS = {"uncached", "cached", "visible", "reasoning"}


class PrivateFrameScanner:
    """Scan one synthetic complete purchase without retaining its frames."""

    def __init__(self, marker: str) -> None:
        if not isinstance(marker, str) or not _MARKER.fullmatch(marker):
            raise ValueError("invalid private marker")
        raw = marker.encode("ascii")
        hex_text = raw.hex().encode("ascii")
        self._patterns = tuple(sorted({
            raw,
            raw.upper(),
            bytes.fromhex(marker),
            hex_text,
            hex_text.upper(),
            raw.upper().hex().encode("ascii"),
            raw.upper().hex().upper().encode("ascii"),
        }, key=len, reverse=True))
        self._tail_length = max(map(len, self._patterns)) - 1
        self._tails: dict[tuple[str, str], bytes] = {}
        self._counts = {"sealed": 0, "delta": 0, "final": 0}
        self._total_bytes = 0
        self._frames_checked = 0
        self._started = False
        self._finished = False

    def _reject(self, reason: str) -> None:
        raise ValueError(reason)

    def _scan_bytes(self, kind: str, representation: str, raw: bytes) -> None:
        key = (kind, representation)
        combined = self._tails.get(key, b"") + raw
        if any(pattern in combined for pattern in self._patterns):
            self._reject("private marker observed in encrypted frame")
        self._tails[key] = combined[-self._tail_length:]

    def observe(self, frame: Any) -> None:
        """Inspect exactly one sealed request, encrypted delta, or final claim."""
        if type(frame) is not dict:
            self._reject("invalid observation frame")
        fields = set(frame)
        if fields == {"sealed"}:
            kind, field = "sealed", "sealed"
            if self._started or self._counts["sealed"]:
                self._reject("invalid observation sequence")
        elif fields == {"delta"}:
            kind, field = "delta", "delta"
            if not self._started or self._finished or self._counts["delta"] >= PRIVATE_DELTA_MAX_FRAGMENTS:
                self._reject("invalid observation sequence")
        elif fields == {"envelope"}:
            kind, field = "final", "envelope"
            if not self._started or self._finished:
                self._reject("invalid observation sequence")
        else:
            self._reject("invalid observation frame")

        if self._frames_checked >= MAX_OBSERVATION_FRAMES:
            self._reject("observation frame limit exceeded")
        canonical = encode(frame)
        if len(canonical) > MAX_OBSERVATION_FRAME_BYTES:
            self._reject("observation frame exceeds size limit")

        if kind in ("sealed", "delta"):
            ciphertext = validate_private_ciphertext(frame, field)
            if kind == "sealed":
                try:
                    decoded = base64.b64decode(frame[field], validate=True)
                except (ValueError, TypeError):
                    self._reject("invalid observation frame")
                # validate_private_ciphertext already enforces canonical base64;
                # keep this equality as a guard against future parser changes.
                if decoded != ciphertext:
                    self._reject("invalid observation frame")
        else:
            body = frame[field]
            if type(body) is not dict or set(body) != _ENVELOPE_FIELDS:
                self._reject("invalid observation frame")
            receipt = body.get("receipt")
            if type(receipt) is not dict or set(receipt) != _RECEIPT_FIELDS:
                self._reject("invalid observation frame")
            counters = receipt.get("counters")
            if type(counters) is not dict or set(counters) != _COUNTER_FIELDS:
                self._reject("invalid observation frame")
            try:
                envelope = envelope_from_dict(body)
            except (KeyError, TypeError, ValueError, OverflowError):
                self._reject("invalid observation frame")
            if encode(envelope_to_dict(envelope)) != encode(body):
                self._reject("noncanonical observation frame")
            ciphertext = envelope.encrypted
            self._scan_bytes(kind, "release-key", envelope.release_key)

        self._total_bytes += len(canonical) + len(ciphertext)
        if self._total_bytes > MAX_OBSERVATION_TOTAL_BYTES:
            self._reject("observation byte limit exceeded")
        self._scan_bytes(kind, "canonical-frame", canonical)
        self._scan_bytes(kind, "ciphertext", ciphertext)
        self._frames_checked += 1
        self._counts[kind] += 1
        if kind == "sealed":
            self._started = True
        elif kind == "final":
            self._finished = True

    def summary(self) -> dict[str, int]:
        """Return counts only; never expose markers, frame data, or paths."""
        if not self._started or not self._finished:
            self._reject("observation is incomplete")
        return {
            "sealed_frames": self._counts["sealed"],
            "delta_frames": self._counts["delta"],
            "final_claims": self._counts["final"],
            "frames_checked": self._frames_checked,
            "marker_matches": 0,
        }

    def request_summary(self) -> dict[str, int]:
        """Summarize exactly one sealed request without implying a result was seen."""
        if (not self._started or self._finished or self._counts["sealed"] != 1
                or self._counts["delta"] != 0 or self._counts["final"] != 0
                or self._frames_checked != 1):
            self._reject("request observation incomplete")
        return {
            "sealed_frames": 1,
            "frames_checked": 1,
            "marker_matches": 0,
        }
