"""Offline handoff of one signed encrypted claim from collector to keeper."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from private_relay import (
    MAX_ENVELOPE_BYTES,
    RelayError,
    _canonical_json,
    _find_order,
    _parse_hex32,
    _read_db,
    _stored_address,
    _unique_pairs,
    store,
)
from timp.wire import envelope_from_dict, envelope_to_dict

MAX_HANDOFF_BYTES = MAX_ENVELOPE_BYTES + 512


class HandoffError(ValueError):
    """Sanitized invalid handoff input or selection."""


def _wire_envelope(data: Any):
    if not isinstance(data, dict):
        raise HandoffError("invalid_handoff")
    try:
        envelope = envelope_from_dict(data)
        if _canonical_json(envelope_to_dict(envelope)) != _canonical_json(data):
            raise HandoffError("invalid_handoff")
    except HandoffError:
        raise
    except Exception:
        raise HandoffError("invalid_handoff") from None
    return envelope


def export_claim(path: Path, channel: bytes, job: bytes) -> bytes:
    """Return one canonical public record for an explicitly selected pending job."""
    try:
        if (not isinstance(channel, bytes) or len(channel) != 32
                or not isinstance(job, bytes) or len(job) != 32):
            raise HandoffError("invalid_selection")
        data = _read_db(Path(path))
        order = _find_order(data, channel, job)
        if order.get("state") != "pending":
            raise HandoffError("claim_not_pending")
        envelope = _wire_envelope(order.get("envelope"))
        if envelope.channel != channel or envelope.receipt.job != job:
            raise HandoffError("claim_identity_mismatch")
        record = {
            "buyer": order["buyer"],
            "meter": order["meter"],
            "envelope": envelope_to_dict(envelope),
        }
        raw = _canonical_json(record)
        if len(raw) > MAX_HANDOFF_BYTES:
            raise HandoffError("handoff_size_limit_exceeded")
        return raw
    except (HandoffError, RelayError):
        raise
    except Exception:
        raise HandoffError("claim_unavailable") from None


def _decode_record(raw: bytes) -> tuple[dict[str, Any], Any]:
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_HANDOFF_BYTES:
        raise HandoffError("invalid_handoff")

    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
        if (not isinstance(record, dict) or set(record) != {"buyer", "meter", "envelope"}
                or _canonical_json(record) != raw):
            raise HandoffError("invalid_handoff")
        _stored_address(record["buyer"])
        _stored_address(record["meter"])
        envelope_data = record["envelope"]
        envelope = _wire_envelope(envelope_data)
        if len(_canonical_json(envelope_to_dict(envelope))) > MAX_ENVELOPE_BYTES:
            raise HandoffError("invalid_handoff")
    except HandoffError:
        raise
    except Exception:
        raise HandoffError("invalid_handoff") from None
    return record, envelope


def import_claim(path: Path, raw: bytes) -> bool:
    """Validate and idempotently import one public envelope into the keeper DB."""
    record, envelope = _decode_record(raw)
    try:
        created = store(Path(path), envelope, buyer=record["buyer"], meter=record["meter"])
    except RelayError:
        raise
    except Exception:
        raise HandoffError("claim_rejected") from None
    return created


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    export = sub.add_parser("export", help="write one pending public claim to stdout")
    export.add_argument("--outbox", type=Path, required=True)
    export.add_argument("--channel", required=True)
    export.add_argument("--job", required=True)
    importer = sub.add_parser("import", help="read one canonical public claim from stdin")
    importer.add_argument("--outbox", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.mode == "export":
            channel = _parse_hex32(args.channel, "channel")
            job = _parse_hex32(args.job, "job")
            raw = export_claim(args.outbox, channel, job)
            output = sys.stdout.buffer
            if output.write(raw) != len(raw):
                raise HandoffError("handoff_output_failed")
            output.flush()
            return 0
        raw = sys.stdin.buffer.read(MAX_HANDOFF_BYTES + 1)
        if not isinstance(raw, bytes) or len(raw) > MAX_HANDOFF_BYTES:
            raise HandoffError("invalid_handoff")
        stored = import_claim(args.outbox, raw)
        sys.stdout.write(json.dumps({"stored": stored}, sort_keys=True, separators=(",", ":")) + "\n")
        return 0
    except (HandoffError, RelayError) as exc:
        sys.stderr.write(f"private_handoff_error:{exc}\n")
        return 2
    except Exception:
        sys.stderr.write("private_handoff_error:unexpected_failure\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
