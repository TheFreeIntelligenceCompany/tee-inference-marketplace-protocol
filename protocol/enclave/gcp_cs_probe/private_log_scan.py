"""Offline check for four random trial markers in a bounded JSON log export."""

import base64
import binascii
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import zlib


MAX_JSON_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 5000
MAX_ENTRY_BYTES = 8 * 1024 * 1024
MAX_TEXT_BYTES = 32 * 1024 * 1024
MAX_FRAGMENT_BYTES = 2 * 1024 * 1024
MAX_BASE64_BYTES = 4 * 1024 * 1024
MAX_DECODED_BYTES = 8 * 1024 * 1024
MAX_COMPRESSED_BYTES = 8 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 8 * 1024 * 1024
_DECOMPRESS_CHUNK_BYTES = 64 * 1024
MAX_HASH_WINDOWS = 250_000
MAX_NODES = 100_000
MAX_COMPRESSION_PROBE_BYTES = 3 * MAX_NODES
MAX_DEPTH = 64
_HASH_RUN = re.compile(rb"[a-f0-9]{32,}")
_HEX_ENCODED = re.compile(rb"(?=((?:3[0-9]|6[1-6]){32}))")
_BASE64_TEXT = re.compile(rb"[A-Za-z0-9+/_-]*={0,2}")


class _Budget:
    def __init__(self):
        self.text_bytes = 0
        self.fragment_bytes = 0
        self.decoded_bytes = 0
        self.compressed_bytes = 0
        self.decompressed_bytes = 0
        self.compression_probe_bytes = 0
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


def _compression_header(raw):
    """Identify standard gzip/zlib header bytes and their minimum member size."""
    if raw.startswith(b"\x1f\x8b"):
        return zlib.MAX_WBITS | 16, 20
    if len(raw) >= 2:
        cmf, flags = raw[0], raw[1]
        if ((cmf & 0x0F) == 8 and (cmf >> 4) <= 7
                and ((cmf << 8) | flags) % 31 == 0):
            return zlib.MAX_WBITS, 8
    return None


def _compression_wbits(raw):
    """Identify complete-size standard wrappers; raw DEFLATE is ignored."""
    header = _compression_header(raw)
    return header[0] if header is not None and len(raw) >= header[1] else None


def _scan_compressed(raw, tags, budget, *, completed=None):
    wbits = _compression_wbits(raw)
    if wbits is None:
        return False
    budget.add("compressed_bytes", len(raw), MAX_COMPRESSED_BYTES)
    try:
        decoder = zlib.decompressobj(wbits)
    except (ValueError, zlib.error, MemoryError):
        raise ValueError("invalid compressed log payload") from None

    pending = raw
    carry = b""
    matched = False
    while True:
        remaining = MAX_DECOMPRESSED_BYTES - budget.decompressed_bytes
        if remaining < 0:
            raise ValueError("excessive log scan work")
        max_output = min(_DECOMPRESS_CHUNK_BYTES, remaining + 1)
        try:
            output = decoder.decompress(pending, max_output)
        except (ValueError, zlib.error, MemoryError):
            raise ValueError("invalid compressed log payload") from None
        if len(output) > remaining:
            raise ValueError("excessive log scan work")
        budget.add("decompressed_bytes", len(output), MAX_DECOMPRESSED_BYTES)

        if output:
            scan_window = carry + output
            matched = _scan_hex_runs(scan_window, tags, budget) or matched
            carry = scan_window[-63:]

        if decoder.unused_data:
            # Reject trailing bytes and concatenated gzip/zlib members.
            raise ValueError("invalid compressed log payload")
        if decoder.eof:
            if decoder.unconsumed_tail:
                raise ValueError("invalid compressed log payload")
            if completed is not None:
                completed.append(True)
            return matched

        unconsumed = decoder.unconsumed_tail
        if unconsumed:
            if unconsumed == pending and not output:
                raise ValueError("invalid compressed log payload")
            pending = unconsumed
            continue
        if len(output) == max_output:
            # Drain any output buffered internally without exceeding the same
            # aggregate output budget.
            pending = b""
            continue
        raise ValueError("invalid compressed log payload")


def _scan_text(value, tags, budget, *, compressed_status=None):
    encoded = value.encode("utf-8")
    budget.add("text_bytes", len(encoded), MAX_TEXT_BYTES)
    if _scan_hex_runs(encoded, tags, budget):
        return True

    # A marker may be embedded in arbitrary decoded bytes. Only attempt strict
    # base64 on complete string values (or an explicitly ordered text-fragment
    # array), with a global decoded-byte budget.
    if _BASE64_TEXT.fullmatch(encoded) is None:
        return False
    compressed_candidate = False
    if len(encoded) < 43:
        # Compressed streams can be shorter than the ordinary 32-byte marker
        # threshold. Probe only the first encoded quartet, reserving its output
        # budget before decoding; ordinary short base64 retains the old fast path.
        if len(encoded) < 4:
            return False
        budget.add("compression_probe_bytes", 3, MAX_COMPRESSION_PROBE_BYTES)
        try:
            prefix = base64.b64decode(encoded[:4], altchars=b"-_", validate=True)
        except (ValueError, binascii.Error):
            return False
        prefix_header = _compression_header(prefix)
        if prefix_header is not None:
            padded_prefix = encoded + b"=" * ((-len(encoded)) % 4)
            decoded_size = (len(padded_prefix) // 4) * 3 - (
                len(padded_prefix) - len(padded_prefix.rstrip(b"="))
            )
            compressed_candidate = decoded_size >= prefix_header[1]
        if not compressed_candidate:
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
        if compressed_candidate:
            raise ValueError("invalid compressed log payload") from None
        return False
    budget.decoded_bytes -= decoded_limit - len(decoded)
    decoded_match = _scan_hex_runs(decoded, tags, budget)
    if decoded_match:
        return decoded_match
    return _scan_compressed(decoded, tags, budget, completed=compressed_status)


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
        text_fragments = value and all(isinstance(fragment, str) for fragment in value)
        if text_fragments:
            fragment_bytes = sum(len(fragment.encode("utf-8")) for fragment in value)
            budget.add("fragment_bytes", fragment_bytes, MAX_FRAGMENT_BYTES)
            # A JSON array gives an explicit order for adjacent text fragments.
            # Do not join strings across object arrays or separate log entries.
            joined_compressed = []
            found = _scan_text("".join(value), tags, budget,
                               compressed_status=joined_compressed)
        else:
            joined_compressed = []
        for child in value:
            try:
                child_match = _scan_value(child, tags, budget, depth + 1)
            except ValueError as exc:
                # A member split across ordered text fragments can look
                # truncated in each individual fragment. Ignore that fragment
                # failure only after the joined stream was fully verified.
                if (not joined_compressed
                        or str(exc) != "invalid compressed log payload"):
                    raise
                child_match = False
            found = child_match or found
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


class MarkerDetected(ValueError):
    """A known synthetic marker was observed in the supplied sample."""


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
        raise MarkerDetected(f"marker detected in {matches} entries")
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
