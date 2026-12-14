"""Offline review of a fully collected Cloud Logging project time window.

The collector owns authentication and must exhaust every entries.list page
before calling this module. This reviewer checks the supplied project scope,
scans all entries for synthetic markers, and reports only bounded counts and
booleans. A clean result is not a privacy or P11 qualification claim.
"""

import calendar
from datetime import datetime
import json
import re
from urllib.parse import unquote

from private_log_scan import summarize


MAX_ENTRIES = 50_000
MAX_EXPORT_BYTES = 64 * 1024 * 1024
SCAN_BATCH = 300
MAX_SCAN_BATCH_BYTES = 24 * 1024 * 1024
MAX_ENTRY_BYTES = 8 * 1024 * 1024
_PROJECT_ID = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]\Z")
_INSTANCE_ID = re.compile(r"(?:0|[1-9][0-9]{0,19})\Z")
_UTC = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.([0-9]{1,9}))?Z\Z"
)
_LOG_PREFIX = "projects/{project}/logs/"
_SERIAL = re.compile(r"serialconsole\.googleapis\.com/serial_port_([1-4])_output\Z")
_SERIAL_DEBUG = "serialconsole.googleapis.com/serial_port_debug_output"
_AUDIT_CATEGORIES = {
    "cloudaudit.googleapis.com/activity": "audit_activity",
    "cloudaudit.googleapis.com/system_event": "audit_system_event",
    "cloudaudit.googleapis.com/policy": "audit_policy",
    "confidential-space-launcher": "confidential_space_launcher",
    "compute.googleapis.com/shielded_vm_integrity": "shielded_vm_integrity",
}
_CATEGORY_KEYS = (
    "audit_activity", "audit_system_event", "audit_policy",
    "serial_port_1", "serial_port_2", "serial_port_3", "serial_port_4",
    "serial_debug", "confidential_space_launcher", "shielded_vm_integrity", "unknown",
)


def _timestamp(value):
    if not isinstance(value, str) or len(value) > 30:
        raise ValueError("invalid timestamp")
    match = _UTC.fullmatch(value)
    if match is None:
        raise ValueError("invalid timestamp")
    try:
        whole = datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        raise ValueError("invalid timestamp") from None
    fraction = int((match.group(2) or "").ljust(9, "0") or "0")
    return calendar.timegm(whole.timetuple()) * 1_000_000_000 + fraction


def _log_category(value, project):
    prefix = _LOG_PREFIX.format(project=project)
    if not isinstance(value, str) or not value.startswith(prefix):
        raise ValueError("invalid project scope")
    encoded_id = value[len(prefix):]
    if not encoded_id or len(encoded_id) > 512 or re.search(r"%(?![0-9a-fA-F]{2})", encoded_id):
        raise ValueError("invalid log category")
    try:
        log_id = unquote(encoded_id, errors="strict")
    except (UnicodeError, ValueError):
        raise ValueError("invalid log category") from None
    serial = _SERIAL.fullmatch(log_id)
    if serial:
        port = serial.group(1)
        return "serial_port_" + port, port
    if log_id == _SERIAL_DEBUG:
        return "serial_debug", "debug"
    return _AUDIT_CATEGORIES.get(log_id, "unknown"), None


def _serial_resource(entry, project, instance):
    resource = entry.get("resource")
    if (not isinstance(resource, dict) or resource.get("type") != "gce_instance"
            or not isinstance(resource.get("labels"), dict)):
        raise ValueError("invalid serial resource")
    labels = resource["labels"]
    project_id = labels.get("project_id")
    instance_id = labels.get("instance_id")
    if project_id != project or not isinstance(instance_id, str) or not _INSTANCE_ID.fullmatch(instance_id):
        raise ValueError("invalid serial resource")
    return instance_id == instance


def _encoded_entry_size(entry):
    try:
        encoded = json.dumps(
            entry, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ValueError("invalid log entry") from None
    if len(encoded) > MAX_ENTRY_BYTES:
        raise ValueError("oversized log entry")
    return len(encoded)


def review_log_window(*, entries, project, instance, start, end, private_start,
                      private_end, fingerprints):
    """Review a fully paginated project log export without returning log data.

    ``entries`` must be the complete flattened result of authenticated,
    project-scoped Cloud Logging pagination. Event timestamps must lie in the
    outer query window. Every entry must also include its Cloud Logging
    ``receiveTimestamp`` so boundary-straddling events remain unresolved.
    """
    try:
        if (not isinstance(project, str) or not _PROJECT_ID.fullmatch(project)
                or not isinstance(instance, str) or not _INSTANCE_ID.fullmatch(instance)):
            raise ValueError("invalid scope")
        start_ns, end_ns = _timestamp(start), _timestamp(end)
        private_start_ns, private_end_ns = _timestamp(private_start), _timestamp(private_end)
        if not start_ns < private_start_ns < private_end_ns < end_ns:
            raise ValueError("invalid window")
        if (not isinstance(entries, list) or not entries or len(entries) > MAX_ENTRIES
                or len(fingerprints) != 4):
            raise ValueError("invalid export")

        total_bytes = 0
        entry_sizes = []
        phases = {
            "before_private": {"entries": 0, "unknown_category_entries": 0},
            "private_or_straddling": {"entries": 0, "unknown_category_entries": 0},
            "after_private": {"entries": 0, "unknown_category_entries": 0},
        }
        categories = {name: 0 for name in _CATEGORY_KEYS}
        overlaps = 0
        prior_console = 0
        subsequent_console = 0
        serial_rows = {str(port): [] for port in range(1, 5)}
        serial_rows["debug"] = []

        for entry in entries:
            if not isinstance(entry, dict) or not entry:
                raise ValueError("invalid entry")
            entry_size = _encoded_entry_size(entry)
            total_bytes += entry_size
            entry_sizes.append(entry_size)
            if total_bytes > MAX_EXPORT_BYTES:
                raise ValueError("oversized export")
            category, serial_port = _log_category(entry.get("logName"), project)
            categories[category] += 1
            event_ns = _timestamp(entry.get("timestamp"))
            receive_ns = _timestamp(entry.get("receiveTimestamp"))
            if not start_ns <= event_ns < end_ns:
                raise ValueError("event outside query window")

            low, high = min(event_ns, receive_ns), max(event_ns, receive_ns)
            if low <= private_end_ns and high >= private_start_ns:
                phase = "private_or_straddling"
                overlaps += 1
            elif high < private_start_ns:
                phase = "before_private"
            else:
                phase = "after_private"
            phases[phase]["entries"] += 1
            if category == "unknown":
                phases[phase]["unknown_category_entries"] += 1

            if serial_port is not None:
                is_target = _serial_resource(entry, project, instance)
                payload = entry.get("textPayload")
                if not isinstance(payload, str):
                    raise ValueError("serial output is incomplete")
                if is_target:
                    if event_ns < private_start_ns and receive_ns < private_start_ns:
                        prior_console += 1
                    if event_ns > private_end_ns and receive_ns > private_end_ns:
                        subsequent_console += 1
                    insert_id = entry.get("insertId")
                    serial_rows[serial_port].append((event_ns, insert_id, payload))

        batch = []
        batch_bytes = 0
        for entry, entry_size in zip(entries, entry_sizes):
            if batch and (len(batch) >= SCAN_BATCH
                          or batch_bytes + entry_size > MAX_SCAN_BATCH_BYTES):
                summarize(batch, fingerprints)
                batch = []
                batch_bytes = 0
            batch.append(entry)
            batch_bytes += entry_size
        if batch:
            summarize(batch, fingerprints)

        # Keep serial fragments ordered by event timestamp; insertId resolves
        # timestamp ties. The index is intentionally not a tie-breaker.
        summarized_rows = {}
        for port, rows in serial_rows.items():
            if rows:
                rows.sort(key=lambda row: (row[0], row[1] if isinstance(row[1], str) else ""))
                same_time = {}
                for event_ns, insert_id, _fragment in rows:
                    if event_ns in same_time:
                        seen = same_time[event_ns]
                        if (not isinstance(insert_id, str) or not insert_id or insert_id in seen
                                or any(not isinstance(item, str) or not item for item in seen)):
                            raise ValueError("ambiguous serial order")
                        seen.add(insert_id)
                    else:
                        same_time[event_ns] = {insert_id}
                fragments = [row[2] for row in rows]
                summarize([{"serial_fragments": fragments}], fingerprints)
            summarized_rows[port] = len(rows)

        return {
            "entries": len(entries),
            "total_bytes": total_bytes,
            "quiet": overlaps == 0,
            "unresolved_overlaps": overlaps,
            "bracketed": prior_console > 0 and subsequent_console > 0,
            "prior_console": prior_console,
            "subsequent_console": subsequent_console,
            "phase_counts": phases,
            "category_counts": categories,
            "serial_fragments": summarized_rows,
            "matches": 0,
        }
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, UnicodeError, RecursionError):
        raise ValueError("log window is incomplete, unbounded or contains a marker") from None
