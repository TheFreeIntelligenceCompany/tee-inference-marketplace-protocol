import hashlib

import pytest

from private_log_window import review_log_window


PROJECT = "synthetic-project"
INSTANCE = "1234567890123456789"
START = "2026-12-13T12:00:00Z"
PRIVATE_START = "2026-12-13T12:05:00Z"
PRIVATE_END = "2026-12-13T12:10:00Z"
END = "2026-12-13T12:15:00Z"
MARKERS = [f"{i:02x}" + "a" * 30 for i in range(4)]
FINGERPRINTS = [hashlib.sha256(marker.encode()).hexdigest() for marker in MARKERS]


def entry(timestamp, receive=None, *, log_id="app", payload="ok", instance=INSTANCE,
          severity="INFO"):
    receive = timestamp if receive is None else receive
    encoded_log = log_id.replace("/", "%2F")
    return {
        "logName": f"projects/{PROJECT}/logs/{encoded_log}",
        "resource": {
            "type": "gce_instance",
            "labels": {"project_id": PROJECT, "instance_id": instance, "zone": "zone-a"},
        },
        "timestamp": timestamp,
        "receiveTimestamp": receive,
        "severity": severity,
        "textPayload": payload,
    }


def serial(port, timestamp, payload, *, receive=None, insert_id="id"):
    row = entry(
        timestamp, receive, log_id=f"serialconsole.googleapis.com/serial_port_{port}_output",
        payload=payload, severity="DEBUG",
    )
    if insert_id is not None:
        row["insertId"] = insert_id
    return row


def review(entries, **overrides):
    args = {
        "entries": entries,
        "project": PROJECT,
        "instance": INSTANCE,
        "start": START,
        "end": END,
        "private_start": PRIVATE_START,
        "private_end": PRIVATE_END,
        "fingerprints": FINGERPRINTS,
    }
    args.update(overrides)
    return review_log_window(**args)


def test_quiet_window_requires_prior_and_subsequent_target_console_evidence():
    rows = [
        serial(1, "2026-12-13T12:04:00.000000001Z", "startup"),
        serial("debug", "2026-12-13T12:04:30Z", "debug startup"),
        entry("2026-12-13T12:06:00Z", payload="DEBUG private-phase-free"),
        serial(1, "2026-12-13T12:11:00.000000001Z", "shutdown"),
        serial("debug", "2026-12-13T12:11:30Z", "debug shutdown"),
    ]
    result = review(rows)
    assert result["entries"] == 5
    assert result["quiet"] is False
    assert result["unresolved_overlaps"] == 1
    assert result["bracketed"] is True
    assert result["prior_console"] == 2
    assert result["subsequent_console"] == 2
    assert result["serial_fragments"] == {"1": 2, "2": 0, "3": 0, "4": 0, "debug": 2}
    assert "startup" not in repr(result)
    assert INSTANCE not in repr(result)


def test_time_parser_accepts_gcp_nanoseconds_and_straddling_receive_time_is_unresolved():
    rows = [
        serial(2, "2026-12-13T12:04:59.999999999Z", "prior", receive="2026-12-13T12:05:00.000000001Z"),
        serial(2, "2026-12-13T12:11:00Z", "later"),
    ]
    result = review(rows)
    assert result["unresolved_overlaps"] == 1
    assert result["quiet"] is False
    assert result["bracketed"] is False


def test_marker_in_entry_after_scanner_batch_boundary_is_rejected():
    rows = [entry("2026-12-13T12:06:00Z") for _ in range(5001)]
    rows[-1]["textPayload"] = MARKERS[3]
    with pytest.raises(ValueError) as exc:
        review(rows)
    assert "marker" in str(exc.value)
    assert MARKERS[3] not in str(exc.value)


def test_ordered_serial_fragments_are_scanned_even_at_debug_severity():
    marker = MARKERS[1]
    rows = [
        serial(4, "2026-12-13T12:04:00Z", marker[16:], insert_id="b"),
        serial(4, "2026-12-13T12:04:00Z", marker[:16], insert_id="a"),
        serial(4, "2026-12-13T12:11:00Z", "later"),
    ]
    with pytest.raises(ValueError) as exc:
        review(rows)
    assert marker not in str(exc.value)


def test_equal_time_serial_fragments_without_unique_insert_ids_are_ambiguous():
    rows = [
        serial(2, "2026-12-13T12:04:00Z", "part one", insert_id=None),
        serial(2, "2026-12-13T12:04:00Z", "part two", insert_id=None),
    ]
    with pytest.raises(ValueError):
        review(rows)


@pytest.mark.parametrize("mutation", [
    lambda row: row.pop("timestamp"),
    lambda row: row.pop("receiveTimestamp"),
    lambda row: row.__setitem__("timestamp", "2026-12-13T12:06:00+00:00"),
    lambda row: row.__setitem__("timestamp", "2026-12-13T12:06:00.1234567890Z"),
    lambda row: row.__setitem__("timestamp", "2026-12-13T12:20:00Z"),
])
def test_missing_malformed_or_out_of_query_timestamps_fail_closed(mutation):
    row = entry("2026-12-13T12:06:00Z")
    mutation(row)
    with pytest.raises(ValueError):
        review([row])


def test_serial_resource_must_use_exact_numeric_instance_id():
    rows = [
        serial(1, "2026-12-13T12:04:00Z", "prior", insert_id="one"),
        serial(1, "2026-12-13T12:11:00Z", "after", insert_id="two"),
    ]
    rows[0]["resource"]["labels"]["instance_id"] = INSTANCE + "0"
    result = review(rows)
    assert result["bracketed"] is False
    assert result["serial_fragments"]["1"] == 1


def test_empty_export_and_invalid_window_are_rejected():
    with pytest.raises(ValueError):
        review([])
    with pytest.raises(ValueError):
        review([entry("2026-12-13T12:06:00Z")], private_end=PRIVATE_START)


def test_known_gcp_categories_are_counted_without_exposing_raw_categories():
    rows = [
        serial(1, "2026-12-13T12:04:00Z", "prior"),
        entry("2026-12-13T12:04:30Z", log_id="confidential-space-launcher"),
        entry("2026-12-13T12:12:00Z", log_id="compute.googleapis.com/shielded_vm_integrity"),
        serial(1, "2026-12-13T12:13:00Z", "later"),
    ]
    result = review(rows)
    assert result["quiet"] is True
    assert result["bracketed"] is True
    assert result["category_counts"]["confidential_space_launcher"] == 1
    assert result["category_counts"]["shielded_vm_integrity"] == 1
    assert result["category_counts"]["unknown"] == 0
