"""Offline check for four random trial markers in a bounded JSON log export."""
import hashlib
import json
from pathlib import Path
import re
import sys


def _matches(entry, tags):
    # A marker can occur inside a longer hex string, at either nibble offset.
    raw = json.dumps(entry, ensure_ascii=False).encode().lower()
    for run in re.finditer(rb"[a-f0-9]{32,}", raw):
        value = run.group()
        for i in range(len(value) - 31):
            if hashlib.sha256(value[i:i + 32]).hexdigest() in tags:
                return True
        for encoded in re.finditer(rb"(?=((?:3[0-9]|6[1-6]){32}))", value):
            if hashlib.sha256(bytes.fromhex(encoded[1].decode())).hexdigest() in tags:
                return True
    return False


def summarize(entries, fingerprints):
    tags = set(fingerprints)
    if (len(fingerprints) != 4 or len(tags) != 4
            or not all(re.fullmatch("[a-f0-9]{64}", tag) for tag in tags)):
        raise ValueError("expected four unique synthetic marker fingerprints")
    if (not isinstance(entries, list) or not 0 < len(entries) < 5000
            or any(not isinstance(entry, dict) or not entry for entry in entries)):
        raise ValueError("empty, invalid or capped log export")
    matches = sum(_matches(entry, tags) for entry in entries)
    if matches:
        raise ValueError(f"marker detected in {matches} entries")
    return {"entries": len(entries), "fingerprints": len(tags), "matches": 0}


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: private_log_scan.py FINGERPRINT_FILE < LOG_EXPORT_JSON")
    try:
        tags = Path(sys.argv[1]).read_text(encoding="ascii").split()
        raw = sys.stdin.buffer.read(32 * 1024 * 1024 + 1)
        if len(raw) > 32 * 1024 * 1024:
            raise ValueError("oversize log export")
        result = summarize(json.loads(raw), tags)
    except Exception:
        # Malformed input and exceptions may themselves contain log data.
        raise SystemExit("log scan failed or found a marker") from None
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
