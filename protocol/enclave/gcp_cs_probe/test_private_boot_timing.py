"""Synthetic timing summaries; no cloud reads or privacy verdicts."""

import copy

import pytest

from private_boot_logs import IMAGE_VERIFICATION_SIGNAL
from private_boot_timing import summarize_timing


PROJECT = "synthetic-project"
INSTANCE = "1234567890123456789"
ZONE = "us-central1-a"
NAME = "worker-1"
START = "2026-12-13T12:00:00Z"
END = "2026-12-13T12:15:00Z"
IMAGE = "2026-12-13T12:01:00Z"


def _entry(timestamp, payload, *, instance=INSTANCE, zone=ZONE, project=PROJECT,
           insert_id="one", port=1, receive=None):
    encoded_log = f"serialconsole.googleapis.com/serial_port_{port}_output".replace("/", "%2F")
    result = {
        "logName": f"projects/{project}/logs/{encoded_log}",
        "resource": {"type": "gce_instance", "labels": {
            "project_id": project, "instance_id": instance, "zone": zone,
        }},
        "timestamp": timestamp,
        "receiveTimestamp": timestamp if receive is None else receive,
        "textPayload": payload,
    }
    if insert_id is not None:
        result["insertId"] = insert_id
    return result


def _project_log(log_id, timestamp, receive):
    encoded_log = log_id.replace("/", "%2F")
    return {
        "logName": f"projects/{PROJECT}/logs/{encoded_log}",
        "resource": {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE,
        }},
        "timestamp": timestamp,
        "receiveTimestamp": receive,
        "jsonPayload": {"synthetic": True},
    }


def _logs():
    return [
        _entry("2026-12-13T12:02:00Z", "startup complete", insert_id="b"),
        _entry(IMAGE, f"{IMAGE_VERIFICATION_SIGNAL}", insert_id="a"),
    ]


def _point(start, end, value=1):
    return {"interval": {"startTime": start, "endTime": end},
            "value": {"int64Value": str(value)}}


def _flow(metric, protocol, points):
    unit = "By" if metric.endswith("egress_bytes_count") else "1"
    return {
        "metric": {"type": metric, "labels": {"protocol": protocol}},
        "resource": {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE,
        }},
        "metricKind": "DELTA", "valueType": "INT64", "unit": unit,
        "points": points,
    }


def _pages():
    connection = "networking.googleapis.com/vm_flow/connection_count"
    egress = "networking.googleapis.com/vm_flow/egress_bytes_count"
    return {
        connection: {"timeSeries": [_flow(connection, "UDP", [
            _point("2026-12-13T12:00:10Z", "2026-12-13T12:00:20Z", 2),
            _point("2026-12-13T12:00:50Z", IMAGE, 3),
            _point("2026-12-13T12:01:00Z", "2026-12-13T12:01:10Z", 4),
            _point("2026-12-13T12:01:10Z", "2026-12-13T12:01:20Z", 5),
        ])]},
        egress: {"timeSeries": [_flow(egress, "ICMPV6", [
            _point("2026-12-13T12:00:30Z", "2026-12-13T12:00:40Z", 6),
            _point("2026-12-13T12:01:10Z", "2026-12-13T12:01:11Z", 0),
            _point("2026-12-13T12:02:00Z", "2026-12-13T12:02:05Z", 7),
        ])]},
    }


def _summarize(entries=None, pages=None, **overrides):
    args = {
        "entries": _logs() if entries is None else entries,
        "pages": _pages() if pages is None else pages,
        "project": PROJECT,
        "zone": ZONE,
        "instance": INSTANCE,
        "name": NAME,
        "start": START,
        "end": END,
    }
    args.update(overrides)
    return summarize_timing(**args)


def test_summary_counts_only_offending_positive_points_by_timing_phase():
    result = _summarize()
    assert result == {
        "port1_entries": 2,
        "image_event_offset_seconds": 60,
        "image_signal_span_seconds": 0,
        "runtime_prefix_first_offset_seconds": None,
        "runtime_prefix_first_span_seconds": None,
        "positive_offending_points_vs_runtime_prefix": None,
        "positive_offending_points": {
            "connection": {"before": 1, "overlap_or_touch": 2, "after": 1, "total": 4},
            "egress_bytes": {"before": 1, "overlap_or_touch": 0, "after": 1, "total": 2},
            "egress_packets": {"before": 0, "overlap_or_touch": 0, "after": 0, "total": 0},
        },
    }


def test_split_image_signal_uses_conservative_fragment_bracket():
    rows = [
        _entry("2026-12-13T12:01:00Z", "verified ", insert_id="a"),
        _entry("2026-12-13T12:02:00Z", "image", insert_id="b"),
    ]
    result = _summarize(entries=rows)
    assert result["image_event_offset_seconds"] is None
    assert result["image_signal_span_seconds"] == 60
    assert result["positive_offending_points"]["connection"] == {
        "before": 1, "overlap_or_touch": 3, "after": 0, "total": 4,
    }


def test_runtime_prefix_is_a_separate_optional_timing_reference():
    runtime = "sha256:" + "0123456789abcdef" * 4
    rows = _logs()
    rows.extend([
        _entry("2026-12-13T12:01:10Z", f"loaded {runtime[7:39]}", insert_id="c"),
        _entry("2026-12-13T12:03:00Z", f"loaded again {runtime[7:39]}", insert_id="d"),
    ])
    result = _summarize(entries=rows, runtime=runtime)
    assert result["image_event_offset_seconds"] == 60
    assert result["runtime_prefix_first_offset_seconds"] == 70
    assert result["runtime_prefix_first_span_seconds"] == 0
    assert result["positive_offending_points_vs_runtime_prefix"] == {
        "connection": {"before": 2, "overlap_or_touch": 2, "after": 0, "total": 4},
        "egress_bytes": {"before": 1, "overlap_or_touch": 0, "after": 1, "total": 2},
        "egress_packets": {"before": 0, "overlap_or_touch": 0, "after": 0, "total": 0},
    }


def test_runtime_prefix_can_be_absent_without_changing_image_event_observation():
    result = _summarize(runtime="sha256:" + "f" * 64)
    assert result["image_event_offset_seconds"] == 60
    assert result["runtime_prefix_first_offset_seconds"] is None
    assert result["runtime_prefix_first_span_seconds"] is None
    assert result["positive_offending_points_vs_runtime_prefix"] is None


def test_invalid_runtime_digest_refuses_generically():
    with pytest.raises(ValueError, match="^boot timing review failed$"):
        _summarize(runtime="not-a-digest")


@pytest.mark.parametrize("entries", [
    [],
    [_entry(IMAGE, "no image marker")],
    [_entry(IMAGE, "verified image verified image")],
    [_entry(IMAGE, "verified ", insert_id="a"),
     _entry("2026-12-13T12:02:00Z", "no match", insert_id="b")],
])
def test_missing_or_multiple_or_split_signal_refuses_generically(entries):
    with pytest.raises(ValueError, match="^boot timing review failed$"):
        _summarize(entries=entries)


@pytest.mark.parametrize("field,value", [
    ("zone", "us-east1-b"),
    ("instance", "1234567890123456788"),
    ("project", "other-project"),
])
def test_target_scope_must_match_exactly(field, value):
    rows = copy.deepcopy(_logs())
    if field == "project":
        rows[1]["logName"] = rows[1]["logName"].replace(PROJECT, value)
        rows[1]["resource"]["labels"]["project_id"] = value
    else:
        rows[1]["resource"]["labels"]["instance_id" if field == "instance" else field] = value
    with pytest.raises(ValueError, match="^boot timing review failed$"):
        _summarize(entries=rows)


def test_equal_timestamp_fragments_without_unique_insert_ids_are_ambiguous():
    rows = [
        _entry(IMAGE, "verified ", insert_id=None),
        _entry(IMAGE, "image", insert_id=None),
    ]
    with pytest.raises(ValueError, match="^boot timing review failed$"):
        _summarize(entries=rows)


@pytest.mark.parametrize("mutation", [
    lambda pages: pages[next(iter(pages))]["timeSeries"][0]["resource"]["labels"].update(
        {"zone": "us-east1-b"}),
    lambda pages: pages[next(iter(pages))]["timeSeries"][0]["points"][0]["interval"].update(
        {"endTime": "2026-12-13T12:16:00Z"}),
    lambda pages: pages[next(iter(pages))]["timeSeries"][0]["points"][0]["value"].update(
        {"int64Value": "-1"}),
    lambda pages: pages[next(iter(pages))]["timeSeries"][0]["points"][0].update(
        {"prompt": "private-marker"}),
])
def test_malformed_or_wrong_scope_metrics_refuse_without_echo(mutation):
    pages = copy.deepcopy(_pages())
    mutation(pages)
    with pytest.raises(ValueError, match="^boot timing review failed$") as exc:
        _summarize(pages=pages)
    assert "private-marker" not in str(exc.value)


def test_unknown_log_categories_and_out_of_window_timestamps_refuse_generically():
    rows = copy.deepcopy(_logs())
    unknown = _entry("2026-12-13T12:03:00Z", "no marker")
    unknown["logName"] = f"projects/{PROJECT}/logs/unclassified"
    unknown["receiveTimestamp"] = "2026-12-13T12:30:00Z"
    rows.append(unknown)
    with pytest.raises(ValueError, match="^boot timing review failed$"):
        _summarize(entries=rows)

    rows = copy.deepcopy(_logs())
    rows[1]["receiveTimestamp"] = "2026-12-13T12:16:00Z"
    with pytest.raises(ValueError, match="^boot timing review failed$"):
        _summarize(entries=rows)


def test_exact_diagnostic_and_interruption_logs_may_arrive_after_query_end():
    rows = [
        *_logs(),
        _project_log("diagnostic-log", "2026-12-13T12:03:00Z", "2026-12-13T12:30:00Z"),
        _project_log("compute.googleapis.com/interruption_report",
                     "2026-12-13T12:04:00Z", "2026-12-13T12:45:00Z"),
    ]
    assert _summarize(entries=rows) == _summarize()


def test_out_of_window_or_malformed_serial_records_remain_refused():
    rows = [*_logs(), _entry("2026-12-13T12:16:00Z", "late serial fragment")]
    with pytest.raises(ValueError, match="^boot timing review failed$"):
        _summarize(entries=rows)

    rows = copy.deepcopy(_logs())
    rows[0]["receiveTimestamp"] = "2026-12-13T12:01:00Z"
    with pytest.raises(ValueError, match="^boot timing review failed$"):
        _summarize(entries=rows)


def test_summary_never_returns_labels_payloads_or_raw_intervals():
    result = _summarize()
    rendered = repr(result)
    for sensitive in (PROJECT, INSTANCE, ZONE, NAME, IMAGE_VERIFICATION_SIGNAL,
                      "ICMPV6", "UDP", "12:00:10Z", "textPayload", "resource",
                      "0123456789abcdef" * 2):
        assert sensitive not in rendered
