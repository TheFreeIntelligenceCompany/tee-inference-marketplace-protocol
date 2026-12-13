"""Offline check for four random trial markers in a bounded JSON log export."""

import base64
import binascii
import hashlib
import json
import math
from pathlib import Path
import re
import sys


MAX_JSON_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 5000
MAX_ENTRY_BYTES = 8 * 1024 * 1024
MAX_TEXT_BYTES = 32 * 1024 * 1024
MAX_FRAGMENT_BYTES = 2 * 1024 * 1024
MAX_BASE64_BYTES = 4 * 1024 * 1024
MAX_DECODED_BYTES = 8 * 1024 * 1024
MAX_HASH_WINDOWS = 250_000
MAX_NODES = 100_000
MAX_DEPTH = 64
_HASH_RUN = re.compile(rb"[a-f0-9]{32,}")
_HEX_ENCODED = re.compile(rb"(?=((?:3[0-9]|6[1-6]){32}))")
_BASE64_TEXT = re.compile(rb"[A-Za-z0-9+/_-]*={0,2}")


class _Budget:
    def __init__(self):
        self.text_bytes = 0
        self.fragment_bytes = 0
        self.decoded_bytes = 0
        self.hash_windows = 0
        self.nodes = 0
        self.entry_bytes = 0

    def add(self, name, amount, limit):
        value = getattr(self, name) + amount
        if value > limit:
            raise ValueError("excessive log scan work")
        setattr(self, name, value)


def _scan_hex_runs(raw, tags, budget):
    # Match lowercase and uppercase marker text, including embedded runs.
    raw = raw.lower()
    for match in _HASH_RUN.finditer(raw):
        start, end = match.span()
        budget.add("hash_windows", end - start - 31, MAX_HASH_WINDOWS)
        for index in range(start, end - 31):
            if hashlib.sha256(raw[index:index + 32]).hexdigest() in tags:
                return True
    for match in _HEX_ENCODED.finditer(raw):
        budget.add("hash_windows", 1, MAX_HASH_WINDOWS)
        if hashlib.sha256(bytes.fromhex(match[1].decode("ascii"))).hexdigest() in tags:
            return True
    return False


def _scan_text(value, tags, budget):
    encoded = value.encode("utf-8")
    budget.add("text_bytes", len(encoded), MAX_TEXT_BYTES)
    if _scan_hex_runs(encoded, tags, budget):
        return True

    # A marker may be embedded in arbitrary decoded bytes. Only attempt strict
    # base64 on complete string values (or an explicitly ordered text-fragment
    # array), with a global decoded-byte budget.
    if len(encoded) < 43 or _BASE64_TEXT.fullmatch(encoded) is None:
        return False
    if len(encoded) > MAX_BASE64_BYTES:
        raise ValueError("excessive log scan work")
    padded = encoded + b"=" * ((-len(encoded)) % 4)
    decoded_limit = (len(padded) // 4) * 3
    budget.add("decoded_bytes", decoded_limit, MAX_DECODED_BYTES)
    try:
        decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        # Text that resembles base64 but has invalid padding is not decoded.
        budget.decoded_bytes -= decoded_limit
        return False
    budget.decoded_bytes -= decoded_limit - len(decoded)
    return _scan_hex_runs(decoded, tags, budget)


def _scan_value(value, tags, budget, depth=0):
    if depth > MAX_DEPTH:
        raise ValueError("excessive log scan work")
    budget.add("nodes", 1, MAX_NODES)
    if isinstance(value, str):
        return _scan_text(value, tags, budget)
    if isinstance(value, dict):
        found = False
        for key, child in value.items():
            if not isinstance(key, str):
                raise ValueError("invalid log entry")
            found = _scan_text(key, tags, budget) or found
            found = _scan_value(child, tags, budget, depth + 1) or found
        return found
    if isinstance(value, list):
        if len(value) > MAX_NODES - budget.nodes:
            raise ValueError("excessive log scan work")
        found = False
        if value and all(isinstance(fragment, str) for fragment in value):
            fragment_bytes = sum(len(fragment.encode("utf-8")) for fragment in value)
            budget.add("fragment_bytes", fragment_bytes, MAX_FRAGMENT_BYTES)
            # A JSON array gives an explicit order for adjacent text fragments.
            # Do not join strings across object arrays or separate log entries.
            found = _scan_text("".join(value), tags, budget)
        for child in value:
            found = _scan_value(child, tags, budget, depth + 1) or found
        return found
    if value is None or isinstance(value, (bool, int)):
        return False
    if isinstance(value, float) and math.isfinite(value):
        return False
    raise ValueError("invalid log entry")


def _matches(entry, tags, budget):
    try:
        raw = json.dumps(
            entry, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError):
        raise ValueError("invalid log entry") from None
    if len(raw) > MAX_ENTRY_BYTES:
        raise ValueError("excessive log scan work")
    budget.add("entry_bytes", len(raw), MAX_JSON_BYTES)
    # Keep the existing raw JSON and hex-of-marker comparisons in addition to
    # decoding base64 strings and scanning ordered text fragments.
    raw_match = _scan_hex_runs(raw, tags, budget)
    decoded_match = _scan_value(entry, tags, budget)
    return raw_match or decoded_match


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _finite_float(raw):
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def _reject_constant(_value):
    raise ValueError("non-finite JSON number")


def _parse_export(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_JSON_BYTES:
        raise ValueError("invalid log export")
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_float=_finite_float,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError):
        raise ValueError("invalid log export") from None


def summarize(entries, fingerprints):
    if (not isinstance(fingerprints, (list, tuple)) or len(fingerprints) != 4
            or any(not isinstance(tag, str) for tag in fingerprints)):
        raise ValueError("expected four unique synthetic marker fingerprints")
    tags = set(fingerprints)
    if (len(tags) != 4
            or not all(re.fullmatch(r"[a-f0-9]{64}", tag) for tag in tags)):
        raise ValueError("expected four unique synthetic marker fingerprints")
    if (not isinstance(entries, list) or not 0 < len(entries) < MAX_ENTRIES
            or any(not isinstance(entry, dict) or not entry for entry in entries)):
        raise ValueError("empty, invalid or capped log export")
    budget = _Budget()
    matches = sum(_matches(entry, tags, budget) for entry in entries)
    if matches:
        raise ValueError(f"marker detected in {matches} entries")
    return {"entries": len(entries), "fingerprints": len(tags), "matches": 0}


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: private_log_scan.py FINGERPRINT_FILE < LOG_EXPORT_JSON")
    try:
        with Path(sys.argv[1]).open("rb") as fingerprint_file:
            fingerprint_raw = fingerprint_file.read(1025)
        if len(fingerprint_raw) > 1024:
            raise ValueError("oversize fingerprint file")
        tags = fingerprint_raw.decode("ascii").split()
        raw = sys.stdin.buffer.read(MAX_JSON_BYTES + 1)
        entries = _parse_export(raw)
        result = summarize(entries, tags)
    except Exception:
        # Malformed input and exceptions may themselves contain log data.
        raise SystemExit("log scan failed or found a marker") from None
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
