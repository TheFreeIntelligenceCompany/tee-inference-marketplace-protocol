"""Synthetic coverage for the no-payment boot-only project log review."""

import hashlib

import pytest

import private_boot_logs
from private_boot_logs import (
    IMAGE_VERIFICATION_SIGNAL,
    KERNEL_BOOT_SIGNAL,
    review_boot_logs,
)


PROJECT = "synthetic-project"
INSTANCE = "1234567890123456789"
START = "2026-12-13T12:00:00Z"
END = "2026-12-13T12:15:00Z"
RUNTIME = "sha256:" + "0123456789abcdef" * 4
RUNTIME_TAG = RUNTIME.removeprefix("sha256:")[:32]
FRESH = ["11111111111111111111111111111111",
         "22222222222222222222222222222222",
         "33333333333333333333333333333333"]
FIXED = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
         "cccccccccccccccccccccccccccccccc"]


def groups_for(markers=None):
    markers = markers or FRESH + FIXED
    tags = [hashlib.sha256(marker.encode("ascii")).hexdigest() for marker in markers]
    fresh05, fresh06, fresh07, fixed05, fixed06, fixed07 = tags
    return ([fresh05, fresh06, fresh07, fixed05],
            [fixed05, fixed06, fixed07, fresh05])


def entry(timestamp, *, log_id="cloudaudit.googleapis.com/activity", payload="clean", instance=INSTANCE,
          project=PROJECT, receive=None, resource_type="gce_instance"):
    receive = timestamp if receive is None else receive
    return {
        "logName": f"projects/{project}/logs/{log_id.replace('/', '%2F')}",
        "resource": {
            "type": resource_type,
            "labels": {"project_id": project, "instance_id": instance, "zone": "zone-a"},
        },
        "timestamp": timestamp,
        "receiveTimestamp": receive,
        "severity": "INFO",
        "textPayload": payload,
    }


def serial(port, timestamp, payload, *, instance=INSTANCE, insert_id="id", receive=None):
    row = entry(
        timestamp,
        log_id=f"serialconsole.googleapis.com/serial_port_{port}_output",
        payload=payload,
        instance=instance,
        receive=receive,
    )
    if insert_id is not None:
        row["insertId"] = insert_id
    return row


def clean_entries():
    first = serial(
        1, "2026-12-13T12:01:00Z",
        f"{IMAGE_VERIFICATION_SIGNAL.upper()} {RUNTIME_TAG[:16]}", insert_id="a",
    )
    second = serial(
        1, "2026-12-13T12:01:01Z",
        f"{RUNTIME_TAG[16:]} {KERNEL_BOOT_SIGNAL.upper()}", insert_id="b",
    )
    launcher = entry(
        "2026-12-13T12:01:02Z", log_id="confidential-space-launcher",
        payload=f"runtime={RUNTIME}",
    )
    # Deliberately return newest entries first, as the collector may paginate
    # in descending timestamp order.
    return [launcher, second, first, entry("2026-12-13T12:02:00Z")]


def review(entries, **overrides):
    arguments = {
        "entries": entries,
        "project": PROJECT,
        "instance": INSTANCE,
        "start": START,
        "end": END,
        "runtime": RUNTIME,
        "groups": groups_for(),
    }
    arguments.update(overrides)
    return review_boot_logs(**arguments)


def test_clean_boot_checks_both_marker_groups_and_returns_only_counts():
    result = review(clean_entries())
    assert result["log_coverage_complete"] is True
    assert result["runtime_liveness_matches"] >= 1
    assert result["image_verification_count"] == 1
    assert result["kernel_boot_count"] == 1
    assert result["unknown_categories"] == 0
    assert result["marker_checks"] == [
        {"entries": 4, "matches": 0}, {"entries": 4, "matches": 0},
    ]
    rendered = repr(result)
    assert RUNTIME not in rendered
    assert RUNTIME_TAG not in rendered
    assert INSTANCE not in rendered
    assert IMAGE_VERIFICATION_SIGNAL not in rendered
    assert KERNEL_BOOT_SIGNAL not in rendered
    assert all(marker not in rendered for marker in FRESH + FIXED)


@pytest.mark.parametrize("marker_index", [1, 5])
def test_marker_in_structured_log_entry_fails_generically(marker_index):
    marker = (FRESH + FIXED)[marker_index]
    rows = clean_entries()
    rows.append(entry("2026-12-13T12:03:00Z", payload=f"nested {marker}"))
    with pytest.raises(ValueError) as error:
        review(rows)
    assert str(error.value) == "boot log review failed"
    assert marker not in str(error.value)


def test_marker_split_across_ordered_port_one_fragments_fails_generically():
    marker = FRESH[0]
    rows = [
        *clean_entries(),
        serial(1, "2026-12-13T12:04:00Z", marker[:15], insert_id="c"),
        serial(1, "2026-12-13T12:04:00Z", marker[15:], insert_id="d"),
    ]
    with pytest.raises(ValueError) as error:
        review(rows)
    assert str(error.value) == "boot log review failed"
    assert marker not in str(error.value)


def test_nonzero_scanner_result_is_never_reported_as_zero_matches(monkeypatch):
    monkeypatch.setattr(
        private_boot_logs,
        "summarize",
        lambda rows, _tags: {"entries": len(rows), "fingerprints": 4, "matches": 1},
    )
    with pytest.raises(ValueError) as error:
        review(clean_entries())
    assert str(error.value) == "boot log review failed"


def test_runtime_digest_prefix_split_across_target_serial_fragments_is_counted():
    rows = [
        serial(1, "2026-12-13T12:01:00Z",
               f"{IMAGE_VERIFICATION_SIGNAL} {RUNTIME_TAG[:16]}", insert_id="a"),
        serial(1, "2026-12-13T12:01:01Z",
               f"{RUNTIME_TAG[16:]} {KERNEL_BOOT_SIGNAL}", insert_id="b"),
    ]
    result = review(rows)
    assert result["runtime_liveness_matches"] == 1
    assert result["log_coverage_complete"] is True


def test_invalid_marker_groups_fail_closed():
    good = groups_for()
    bad = [
        (good[0][:-1], good[1]),
        (good[0], good[1][:-1]),
        (good[0], [*good[1][:3], "not-a-hash"]),
        ([*good[0][:3], good[1][1]], good[1]),
    ]
    for groups in bad:
        with pytest.raises(ValueError):
            review(clean_entries(), groups=groups)


@pytest.mark.parametrize("mutate", [
    lambda rows: rows[0].__setitem__("timestamp", "2026-12-13T12:30:00Z"),
    lambda rows: rows[0].pop("receiveTimestamp"),
    lambda rows: rows[0]["resource"]["labels"].__setitem__("project_id", "other-project"),
    lambda rows: rows[0]["resource"]["labels"].__setitem__("instance_id", "01"),
])
def test_bad_time_and_resource_scope_fail_closed(mutate):
    rows = clean_entries()
    mutate(rows)
    with pytest.raises(ValueError) as error:
        review(rows)
    assert str(error.value) == "boot log review failed"


def test_wrong_serial_instance_is_scanned_but_does_not_satisfy_target_liveness():
    rows = [
        serial(1, "2026-12-13T12:01:00Z",
               f"{RUNTIME_TAG} {IMAGE_VERIFICATION_SIGNAL} {KERNEL_BOOT_SIGNAL}",
               instance="9876543210123456789"),
        entry("2026-12-13T12:02:00Z", log_id="confidential-space-launcher",
              payload="launcher ready"),
    ]
    result = review(rows)
    assert result["log_coverage_complete"] is False
    assert result["runtime_liveness_matches"] == 0
    assert result["image_verification_count"] == 0
    assert result["kernel_boot_count"] == 0


@pytest.mark.parametrize(
    "rows,expected_runtime,expected_image,expected_kernel",
    [
    ([entry("2026-12-13T12:01:00Z", log_id="confidential-space-launcher",
            payload="launcher ready")], 0, 0, 0),
    ([serial(1, "2026-12-13T12:01:00Z",
             f"{IMAGE_VERIFICATION_SIGNAL} {KERNEL_BOOT_SIGNAL}", insert_id="a"),
      serial(1, "2026-12-13T12:01:01Z", KERNEL_BOOT_SIGNAL, insert_id="b"),
      entry("2026-12-13T12:02:00Z", log_id="confidential-space-launcher",
            payload=f"image={RUNTIME_TAG}")], 1, 1, 2),
    ([serial(1, "2026-12-13T12:01:00Z", KERNEL_BOOT_SIGNAL, insert_id="a"),
      entry("2026-12-13T12:02:00Z", log_id="confidential-space-launcher",
            payload=f"image={RUNTIME_TAG}")], 1, 0, 1),
    ([serial(1, "2026-12-13T12:01:00Z",
             f"{IMAGE_VERIFICATION_SIGNAL} {KERNEL_BOOT_SIGNAL}", insert_id="a"),
      serial(1, "2026-12-13T12:01:01Z", IMAGE_VERIFICATION_SIGNAL, insert_id="b"),
      entry("2026-12-13T12:02:00Z", log_id="confidential-space-launcher",
            payload=f"image={RUNTIME_TAG}")], 1, 2, 1),
    ]
)
def test_missing_runtime_or_missing_or_duplicate_boot_signals_are_inconclusive(
    rows, expected_runtime, expected_image, expected_kernel
):
    result = review(rows)
    assert result["log_coverage_complete"] is False
    assert result["runtime_liveness_matches"] == expected_runtime
    assert result["image_verification_count"] == expected_image
    assert result["kernel_boot_count"] == expected_kernel


def test_unknown_categories_make_coverage_inconclusive_without_disclosing_data():
    rows = clean_entries()
    rows.append(entry("2026-12-13T12:03:00Z", log_id="new-unclassified-source"))
    result = review(rows)
    assert result["log_coverage_complete"] is False
    assert result["unknown_categories"] == 1
    assert "new-unclassified-source" not in repr(result)


def test_empty_or_invalid_window_fails_closed():
    with pytest.raises(ValueError):
        review([])
    with pytest.raises(ValueError):
        review(clean_entries(), end=START)
