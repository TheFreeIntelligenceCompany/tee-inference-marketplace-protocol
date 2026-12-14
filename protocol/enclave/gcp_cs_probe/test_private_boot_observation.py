"""Synthetic offline checks for boot fingerprints in serial and metrics."""

from __future__ import annotations

import copy
import hashlib

import pytest

import private_boot_observation as observation


PROJECT = "synthetic-project"
ZONE = "us-central1-a"
INSTANCE = "1234567890123456"
NAME = "synthetic-worker"
RUNTIME = "sha256:" + "f" * 64
FIXED = {
    "P05": "54494d505f5030355f53594e54483031",
    "P06": "54494d505f5030365f53594e54483031",
    "P07": "54494d505f5030375f53594e54483031",
}
RANDOM = {
    "P05": "0123456789abcdef0123456789abcdef",
    "P06": "1123456789abcdef0123456789abcdef",
    "P07": "2123456789abcdef0123456789abcdef",
}
CONTROLS = ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]
START = "2026-12-13T14:05:00Z"
END = "2026-12-13T14:30:00Z"
CPU = "compute.googleapis.com/instance/cpu/utilization"
INTERCEPT = "compute.googleapis.com/intercept/intercepted_packets_count"
MIRROR = "compute.googleapis.com/mirroring/mirrored_packets_count"


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def marker(label: str) -> str:
    return RANDOM[label] if label in RANDOM else FIXED["P" + label[-2:]]


def proof():
    return {
        "proof": "accepted",
        "controls": list(CONTROLS),
        "ref": "a" * 64,
        "probe_close_roundtrip_ms": 17,
        "boot_fingerprints": {label: _sha(RANDOM[label]) for label in ("P05", "P06", "P07")},
    }


def responses(contents=None):
    contents = contents or {}
    return {
        port: {
            "kind": "compute#serialPortOutput",
            "contents": contents.get(port, ""),
            "start": "0",
            "next": str(len(contents.get(port, "").encode("utf-8"))),
            "selfLink": (
                "https://www.googleapis.com/compute/v1/projects/"
                f"{PROJECT}/zones/{ZONE}/instances/{NAME}/serialPort?port={port}&start=0"
            ),
        }
        for port in range(1, 5)
    }


def metrics():
    resource = {"type": "gce_instance", "labels": {
        "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE,
    }}
    descriptors = [
        {"type": CPU, "monitoredResourceTypes": ["gce_instance"],
         "labels": [{"key": "instance_name", "valueType": "STRING"}],
         "metricKind": "GAUGE", "valueType": "DOUBLE", "unit": "10^2.%"},
        {"type": INTERCEPT, "monitoredResourceTypes": ["gce_instance"],
         "labels": [], "metricKind": "DELTA", "valueType": "INT64", "unit": "1"},
        {"type": MIRROR, "monitoredResourceTypes": ["gce_instance"],
         "labels": [], "metricKind": "DELTA", "valueType": "INT64", "unit": "1"},
    ]

    def row(metric, labels, kind, value_type, unit, value):
        return {
            "metric": {"type": metric, "labels": labels},
            "resource": copy.deepcopy(resource),
            "metricKind": kind,
            "valueType": value_type,
            "unit": unit,
            "points": [{"interval": {"startTime": "2026-12-13T14:09:00Z",
                                       "endTime": "2026-12-13T14:10:00Z"},
                        "value": value}],
        }

    return {
        "descriptors": descriptors,
        "pages": {
            CPU: {"timeSeries": [row(CPU, {"instance_name": NAME}, "GAUGE", "DOUBLE",
                                      "10^2.%", {"doubleValue": 0.37})]},
            INTERCEPT: {"timeSeries": [row(INTERCEPT, {}, "DELTA", "INT64", "1",
                                             {"int64Value": "3"})]},
            MIRROR: {"timeSeries": [row(MIRROR, {}, "DELTA", "INT64", "1",
                                          {"int64Value": "0"})]},
        },
        "project": PROJECT,
        "instance": INSTANCE,
        "zone": ZONE,
        "name": NAME,
        "start": START,
        "end": END,
    }


def test_marker_groups_match_fixed_ascii_hex_labels_and_random_marker_hashes():
    first, second = observation.marker_groups(proof())
    assert first == [_sha(RANDOM["P05"]), _sha(RANDOM["P06"]), _sha(RANDOM["P07"]), _sha(FIXED["P05"])]
    assert second == [_sha(FIXED["P05"]), _sha(FIXED["P06"]), _sha(FIXED["P07"]), _sha(RANDOM["P05"])]


@pytest.mark.parametrize("mutation", [
    lambda value: value.update(extra="sensitive"),
    lambda value: value.update(proof="failed"),
    lambda value: value.update(controls=["H02"]),
    lambda value: value.update(ref="0" * 64),
    lambda value: value.update(probe_close_roundtrip_ms=True),
    lambda value: value.update(boot_fingerprints={"P05": "1" * 64}),
    lambda value: value["boot_fingerprints"].update(P07=value["boot_fingerprints"]["P06"]),
])
def test_marker_groups_rejects_malformed_or_extra_proof_fields(mutation):
    value = proof()
    mutation(value)
    with pytest.raises(ValueError) as exc:
        observation.marker_groups(value)
    assert str(exc.value) == "boot observation incomplete"
    assert "sensitive" not in str(exc.value)


def test_confirm_probes_requires_same_fingerprints_and_distinct_refs():
    first, second = proof(), proof()
    second["ref"] = "b" * 64
    assert observation.confirm_probes(first, second) == {
        "probes": 2, "fingerprints": 3, "distinct_refs": True,
    }
    second["boot_fingerprints"]["P06"] = _sha("different synthetic marker")
    with pytest.raises(ValueError, match="boot observation incomplete"):
        observation.confirm_probes(first, second)
    second = proof()
    with pytest.raises(ValueError, match="boot observation incomplete"):
        observation.confirm_probes(first, second)


def test_clean_serial_result_is_counts_only_and_runtime_liveness_is_inconclusive_without_digest():
    clean = observation.review_boot_serial(
        proof=proof(), responses=responses({1: "boot " + RUNTIME, 2: "ready"}),
        project=PROJECT, zone=ZONE, name=NAME, runtime=RUNTIME,
    )
    assert clean["matches"] == 0 and clean["scanner_groups_checked"] == 2
    assert clean["runtime_observed"] is True and clean["liveness_observed"] is True
    assert RUNTIME not in repr(clean) and NAME not in repr(clean) and INSTANCE not in repr(clean)

    inconclusive = observation.review_boot_serial(
        proof=proof(), responses=responses({1: "boot output"}), project=PROJECT,
        zone=ZONE, name=NAME, runtime=RUNTIME,
    )
    assert inconclusive["runtime_observed"] is False
    assert inconclusive["liveness_observed"] is False

    half_digest = observation.review_boot_serial(
        proof=proof(), responses=responses({1: "boot " + RUNTIME[7:39]}),
        project=PROJECT, zone=ZONE, name=NAME, runtime=RUNTIME,
    )
    assert half_digest["runtime_observed"] is True


@pytest.mark.parametrize("label", ["P05", "P06", "P07", "fixed05", "fixed06", "fixed07"])
def test_serial_wrapper_rejects_each_of_six_marker_preimages(label):
    value = marker(label)
    with pytest.raises(ValueError) as exc:
        observation.review_boot_serial(
            proof=proof(), responses=responses({2: "prefix " + value + " suffix"}),
            project=PROJECT, zone=ZONE, name=NAME, runtime=RUNTIME,
        )
    assert str(exc.value) == "boot observation incomplete"
    assert value not in str(exc.value)


def test_serial_wrapper_rejects_nonzero_match_result_from_underlying_review(monkeypatch):
    monkeypatch.setattr(observation, "review_serial_ports", lambda **_: {"matches": 1})
    with pytest.raises(ValueError, match="boot observation incomplete"):
        observation.review_boot_serial(
            proof=proof(), responses=responses({1: "boot " + RUNTIME}),
            project=PROJECT, zone=ZONE, name=NAME, runtime=RUNTIME,
        )


def test_metric_wrapper_reports_full_scope_coverage_and_network_counts():
    result = observation.review_boot_metrics(
        proof=proof(), **metrics(),
    )
    assert result["status"] == "complete"
    assert result["metric_coverage_complete"] is True
    assert result["missing_type_count"] == 0
    assert result["instance_id_confirmed"] is True and result["vm_name_confirmed"] is True
    assert result["matches"] == 0 and result["scanner_groups_checked"] == 2
    assert result["network_counters"][INTERCEPT] == {"samples": 1, "nonzero": 1}
    assert result["network_counters"][MIRROR] == {"samples": 1, "nonzero": 0}
    assert PROJECT not in repr(result) and INSTANCE not in repr(result) and NAME not in repr(result)


@pytest.mark.parametrize("label", ["P05", "P06", "P07", "fixed05", "fixed06", "fixed07"])
def test_metric_wrapper_scans_each_marker_before_schema_validation(label):
    data = metrics()
    value = marker(label)
    data["pages"][CPU]["timeSeries"][0]["metric"]["labels"]["instance_name"] = value
    with pytest.raises(ValueError) as exc:
        observation.review_boot_metrics(proof=proof(), **data)
    assert str(exc.value) == "boot observation incomplete"
    assert value not in str(exc.value)


def test_metric_wrapper_refuses_returned_match_count_and_wrong_vm_scope(monkeypatch):
    monkeypatch.setattr(observation, "_review_metrics", lambda **_: {
        "active_instance_types": 1, "observed_types": 1, "series": 1, "points": 1, "matches": 1,
    })
    with pytest.raises(ValueError, match="boot observation incomplete"):
        observation.review_boot_metrics(proof=proof(), **metrics())

    data = metrics()
    data["pages"][CPU]["timeSeries"][0]["resource"]["labels"]["instance_id"] = "wrong-id"
    with pytest.raises(ValueError, match="boot observation incomplete"):
        observation.review_boot_metrics(proof=proof(), **data)


def test_metric_wrapper_distinguishes_missing_types_without_reporting_pass():
    data = metrics()
    data["pages"][MIRROR]["timeSeries"] = []
    result = observation.review_boot_metrics(proof=proof(), **data)
    assert result["status"] == "incomplete"
    assert result["metric_coverage_complete"] is False
    assert result["missing_type_count"] == 1
    assert result["observed_types"] == 2 and result["matches"] == 0

    data = metrics()
    data["pages"].pop(MIRROR)
    result = observation.review_boot_metrics(proof=proof(), **data)
    assert result["status"] == "incomplete"
    assert result["metric_coverage_complete"] is False
    assert result["missing_type_count"] == 1
    assert result["observed_types"] == 2


def test_metric_wrapper_rejects_missing_name_and_unexpected_schema():
    data = metrics()
    data["pages"][CPU]["timeSeries"][0]["metric"]["labels"]["instance_name"] = "other-worker"
    with pytest.raises(ValueError, match="boot observation incomplete"):
        observation.review_boot_metrics(proof=proof(), **data)

    data = metrics()
    data["pages"][CPU]["timeSeries"][0]["prompt"] = "sensitive"
    with pytest.raises(ValueError) as exc:
        observation.review_boot_metrics(proof=proof(), **data)
    assert "sensitive" not in str(exc.value)


def test_metric_wrapper_never_passes_without_vm_name_in_metric_labels():
    data = metrics()
    data["descriptors"][0]["labels"] = []
    data["pages"][CPU]["timeSeries"][0]["metric"]["labels"] = {}
    result = observation.review_boot_metrics(proof=proof(), **data)
    assert result["instance_id_confirmed"] is True
    assert result["vm_name_confirmed"] is False
    assert result["metric_coverage_complete"] is True
    assert result["status"] == "incomplete"
