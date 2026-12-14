"""Offline CLI controls for observing synthetic private boot evidence."""

import base64
import copy
import gzip
import hashlib
import io
import json
import zlib

import pytest

import observe_private_boot
import private_boot_observation
import private_public_controls


PROJECT = "synthetic-project"
PROJECT_NUMBER = "123456789012"
ZONE = "us-central1-a"
NAME = "synthetic-worker"
CONTROL_NAME = "synthetic-vm-" + "a" * 32
INSTANCE = "1234567890123456789"
RUNTIME = "sha256:" + "f" * 64
START = "2026-12-13T14:05:00Z"
END = "2026-12-13T14:30:00Z"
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
MARKERS = [RANDOM[key] for key in ("P05", "P06", "P07")] + [
    FIXED[key] for key in ("P05", "P06", "P07")
]
CONTROLS = ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]
CPU = "compute.googleapis.com/instance/cpu/utilization"
INTERCEPT = "compute.googleapis.com/intercept/intercepted_packets_count"
MIRROR = "compute.googleapis.com/mirroring/mirrored_packets_count"
ENCODINGS = ("plaintext", "hex", "base64", "gzip", "zlib")
CHANNELS = ("serial", "launcher", "serial-fragments", "metrics")


def _sha(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _proof(ref="a" * 64):
    return {
        "proof": "accepted",
        "controls": list(CONTROLS),
        "ref": ref,
        "probe_close_roundtrip_ms": 17,
        "boot_fingerprints": {key: _sha(RANDOM[key]) for key in ("P05", "P06", "P07")},
    }


def _proof_stream(first=None, second=None):
    first = _proof() if first is None else first
    second = _proof(ref="b" * 64) if second is None else second
    return io.BytesIO((json.dumps(first) + "\n" + json.dumps(second) + "\n").encode("utf-8"))


def _encoded(marker, encoding):
    value = marker.encode("ascii")
    if encoding == "plaintext":
        return marker
    if encoding == "hex":
        return value.hex()
    if encoding == "base64":
        return base64.b64encode(value).decode("ascii")
    if encoding == "gzip":
        return base64.b64encode(gzip.compress(value, mtime=0)).decode("ascii")
    if encoding == "zlib":
        return base64.b64encode(zlib.compress(value)).decode("ascii")
    raise AssertionError("unknown synthetic encoding")


def _serial_responses(contents=None, *, name=NAME):
    contents = contents or {}
    responses = {}
    for port in range(1, 5):
        text = contents.get(port, "")
        responses[port] = {
            "kind": "compute#serialPortOutput",
            "contents": text,
            "start": "0",
            "next": str(len(text.encode("utf-8"))),
            "selfLink": (
                "https://www.googleapis.com/compute/v1/projects/"
                f"{PROJECT}/zones/{ZONE}/instances/{name}/serialPort?port={port}&start=0"
            ),
        }
    return responses


def _log_entry(log_id, payload, *, timestamp="2026-12-13T14:12:00Z", insert_id=None,
               structured=False):
    row = {
        "logName": f"projects/{PROJECT}/logs/{log_id.replace('/', '%2F')}",
        "resource": {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE}},
        "timestamp": timestamp,
        "receiveTimestamp": timestamp,
        "severity": "DEBUG" if log_id.startswith("serialconsole.") else "INFO",
    }
    if structured:
        row["jsonPayload"] = {"message": {"status": "retained", "detail": payload}}
    else:
        row["textPayload"] = payload
    if insert_id is not None:
        row["insertId"] = insert_id
    return row


def _metrics():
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

    pages = {
        CPU: {"timeSeries": [row(CPU, {"instance_name": NAME}, "GAUGE", "DOUBLE",
                                  "10^2.%", {"doubleValue": 0.37})]},
        INTERCEPT: {"timeSeries": [row(INTERCEPT, {}, "DELTA", "INT64", "1",
                                        {"int64Value": "3"})]},
        MIRROR: {"timeSeries": [row(MIRROR, {}, "DELTA", "INT64", "1",
                                     {"int64Value": "0"})]},
    }
    return descriptors, pages


def _clean_serial():
    return _serial_responses({1: "Linux version 1 verified image " + RUNTIME, 2: "ready"})


def _clean_logs():
    return [
        _log_entry("confidential-space-launcher", "container started", structured=True),
        _log_entry("serialconsole.googleapis.com/serial_port_1_output",
                   "Linux version 1 verified image " + RUNTIME),
    ]


def _timing_summary():
    empty = {"before": 0, "overlap_or_touch": 0, "after": 0, "total": 0}
    return {
        "port1_entries": 1,
        "image_event_offset_seconds": 7,
        "image_signal_span_seconds": 0,
        "runtime_prefix_first_offset_seconds": None,
        "runtime_prefix_first_span_seconds": None,
        "positive_offending_points": {
            "connection": dict(empty), "egress_bytes": dict(empty),
            "egress_packets": dict(empty),
        },
        "positive_offending_points_vs_runtime_prefix": None,
    }


def _argv(mode):
    return [
        mode, "--project", PROJECT, "--project-number", PROJECT_NUMBER,
        "--zone", ZONE, "--name", NAME, "--instance", INSTANCE,
        "--runtime", RUNTIME, "--start", START, "--end", END,
    ]


def _controls_argv():
    argv = _argv("controls")
    argv[argv.index("--name") + 1] = CONTROL_NAME
    return argv


def _control_exports(*, hits=True):
    fake = _FakeBootExports()
    suffix = "a" * 32
    fake._serial = _serial_responses({1: "runtime " + RUNTIME}, name=CONTROL_NAME)
    fake._logs = [_log_entry("confidential-space-launcher",
                             suffix if hits else "ordinary startup")]
    descriptors, pages = _metrics()
    pages[CPU]["timeSeries"][0]["metric"]["labels"]["instance_name"] = (
        CONTROL_NAME if hits else "other-vm")
    fake._metrics = descriptors, pages
    return fake


class _FakeBootExports:
    def __init__(self, *, serial=None, logs=None, metrics=None):
        self._serial = _clean_serial() if serial is None else serial
        self._logs = _clean_logs() if logs is None else logs
        self._metrics = _metrics() if metrics is None else metrics
        self.calls = []

    def serial(self):
        self.calls.append("serial")
        return self._serial

    def logs(self):
        self.calls.append("logs")
        return self._logs

    def metrics(self):
        self.calls.append("metrics")
        return self._metrics


def _install_exports(monkeypatch, fake):
    def factory(**_scope):
        return fake
    monkeypatch.setattr(observe_private_boot, "BootExports", factory)


def _invoke(monkeypatch, capsys, mode, fake, stream=None):
    _install_exports(monkeypatch, fake)
    try:
        code = observe_private_boot.main(_argv(mode), stream=_proof_stream() if stream is None else stream)
    except SystemExit as exc:
        raise AssertionError("wrapper exited without returning a disposition") from exc
    captured = capsys.readouterr()
    return code, captured


def _assert_sanitized(captured):
    rendered = captured.out + captured.err
    for secretish in (PROJECT, PROJECT_NUMBER, NAME, INSTANCE, RUNTIME, *MARKERS,
                      "a" * 64, "b" * 64):
        assert secretish not in rendered


def test_clean_serial_and_retained_cli_outputs_are_counts_only(monkeypatch, capsys):
    serial = _FakeBootExports()
    code, captured = _invoke(monkeypatch, capsys, "serial", serial)
    assert code == 0
    serial_output = json.loads(captured.out)
    assert set(serial_output) == {"serial"}
    assert serial_output["serial"]["observed"] is True
    assert serial.calls == ["serial"]
    _assert_sanitized(captured)
    retained = _FakeBootExports()
    code, captured = _invoke(monkeypatch, capsys, "retained", retained)
    assert code == 0
    retained_output = json.loads(captured.out)
    assert set(retained_output) == {"logs", "metrics"}
    assert retained_output["logs"]["observed"] is True
    assert retained_output["metrics"]["observed"] is True
    assert retained.calls == ["logs", "metrics"]
    _assert_sanitized(captured)


def test_controls_cli_uses_all_collected_channels_and_reports_aggregate_result(monkeypatch, capsys):
    fake = _control_exports()
    _install_exports(monkeypatch, fake)
    monkeypatch.setattr(observe_private_boot, "review_boot_serial",
                        lambda **_: pytest.fail("controls replaced strict serial review"))
    monkeypatch.setattr(observe_private_boot, "review_boot_metrics",
                        lambda **_: pytest.fail("controls replaced strict metric review"))
    monkeypatch.setattr(observe_private_boot, "review_boot_logs",
                        lambda **_: pytest.fail("controls replaced strict log review"))

    code = observe_private_boot.main(_controls_argv(), stream=_proof_stream())
    captured = capsys.readouterr()
    result = json.loads(captured.out)

    assert code == 0
    assert set(result) == {"controls"}
    assert result["controls"]["observed"] is True
    assert result["controls"]["complete"] is True
    assert fake.calls == ["serial", "logs", "metrics"]
    _assert_sanitized(captured)


def test_controls_cli_refuses_incomplete_result_and_details_before_collection(monkeypatch, capsys):
    fake = _control_exports(hits=False)
    _install_exports(monkeypatch, fake)
    code = observe_private_boot.main(_controls_argv(), stream=_proof_stream())
    result = json.loads(capsys.readouterr().out)
    assert code == 1 and result["controls"]["observed"] is False
    assert result["controls"]["complete"] is False
    assert fake.calls == ["serial", "logs", "metrics"]

    fake = _control_exports()
    _install_exports(monkeypatch, fake)
    code = observe_private_boot.main(_controls_argv() + ["--details"], stream=_proof_stream())
    result = json.loads(capsys.readouterr().out)
    assert code == 1 and result == {"input": {"observed": False, "refused": True}}
    assert fake.calls == []


def _planted_fake(channel, marker, encoding):
    payload = _encoded(marker, encoding)
    fake = _FakeBootExports()
    if channel == "serial":
        fake._serial = _serial_responses({1: "Linux version 1 verified image " + RUNTIME,
                                          2: payload})
    elif channel == "launcher":
        fake._logs = _clean_logs() + [
            _log_entry("confidential-space-launcher", payload, structured=True),
        ]
    elif channel == "serial-fragments":
        cut = max(1, len(payload) // 2)
        # Return the rows backwards: the observer must honor insertId order.
        fake._logs = _clean_logs() + [
            _log_entry("serialconsole.googleapis.com/serial_port_4_output",
                       payload[cut:], insert_id="b"),
            _log_entry("serialconsole.googleapis.com/serial_port_4_output",
                       payload[:cut], insert_id="a"),
        ]
    elif channel == "metrics":
        descriptors, pages = _metrics()
        pages[CPU]["timeSeries"][0]["metric"]["labels"]["synthetic_probe"] = payload
        fake._metrics = descriptors, pages
    else:
        raise AssertionError("unknown observation channel")
    return fake


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("marker", MARKERS)
def test_cli_refuses_each_synthetic_marker_in_every_supported_channel(
    channel, encoding, marker, monkeypatch, capsys,
):
    fake = _planted_fake(channel, marker, encoding)
    code, captured = _invoke(monkeypatch, capsys, "serial" if channel == "serial" else "retained", fake)
    assert code != 0
    _assert_sanitized(captured)
    if channel == "serial":
        assert fake.calls == ["serial"]
    else:
        # Both independently collected retained channels must be reviewed even
        # when one of their real reviewers refuses a planted marker.
        assert fake.calls == ["logs", "metrics"]


@pytest.mark.parametrize("marker", MARKERS)
@pytest.mark.parametrize("encoding", ENCODINGS)
def test_metric_marker_is_scanned_before_strict_metric_schema(monkeypatch, capsys, marker, encoding):
    fake = _planted_fake("metrics", marker, encoding)
    scan_calls = []
    schema_calls = []
    real_summarize = private_boot_observation.summarize
    real_review_metrics = private_boot_observation._review_metrics

    def observed_summarize(entries, fingerprints):
        scan_calls.append((entries, fingerprints))
        return real_summarize(entries, fingerprints)

    def observed_review_metrics(**kwargs):
        schema_calls.append(kwargs)
        return real_review_metrics(**kwargs)

    monkeypatch.setattr(private_boot_observation, "summarize", observed_summarize)
    monkeypatch.setattr(private_boot_observation, "_review_metrics", observed_review_metrics)
    code, captured = _invoke(monkeypatch, capsys, "retained", fake)
    assert code != 0
    assert scan_calls
    assert schema_calls == []
    assert fake.calls == ["logs", "metrics"]
    _assert_sanitized(captured)


@pytest.mark.parametrize("case", ["malformed", "oversized", "missing", "repeated", "changed"])
def test_cli_refuses_bad_or_nonindependent_proof_lines_before_collecting(case, monkeypatch, capsys):
    first = _proof()
    second = _proof(ref="b" * 64)
    if case == "malformed":
        stream = io.BytesIO(b"not-json\n" + json.dumps(second).encode() + b"\n")
    elif case == "oversized":
        stream = io.BytesIO((json.dumps(first) + " " * (2 * 1024 * 1024) + "\n"
                             + json.dumps(second) + "\n").encode())
    elif case == "missing":
        stream = io.BytesIO((json.dumps(first) + "\n").encode())
    elif case == "repeated":
        stream = _proof_stream(first, _proof(ref=first["ref"]))
    else:
        changed = _proof(ref="b" * 64)
        changed["boot_fingerprints"]["P06"] = _sha("different synthetic marker")
        stream = _proof_stream(first, changed)

    fake = _FakeBootExports()
    code, captured = _invoke(monkeypatch, capsys, "serial", fake, stream=stream)
    assert code != 0
    assert fake.calls == []
    _assert_sanitized(captured)


@pytest.mark.parametrize("issue", ["console", "reboot", "missing-series", "refusal"])
def test_incomplete_channel_cannot_be_counted_as_clean(monkeypatch, capsys, issue):
    fake = _FakeBootExports()
    mode = "retained"
    if issue == "console":
        mode = "serial"
        fake._serial = _serial_responses({1: "boot without digest"})
    elif issue == "reboot":
        fake._logs[-1]["textPayload"] += "\nLinux version 2"
    elif issue == "missing-series":
        fake._metrics[1][MIRROR] = {}
    else:
        def refused():
            fake.calls.append("logs")
            raise RuntimeError(MARKERS[1])

        fake.logs = refused
    code, captured = _invoke(monkeypatch, capsys, mode, fake)
    assert code == 1
    result = json.loads(captured.out)
    if mode == "serial":
        assert result["serial"]["observed"] is False
    else:
        assert fake.calls == ["logs", "metrics"]
        assert result["metrics"]["observed"] is (issue != "missing-series")
        assert result["logs"]["observed"] is (issue == "missing-series")
    _assert_sanitized(captured)


def _retained_details(monkeypatch, capsys, fake):
    _install_exports(monkeypatch, fake)
    code = observe_private_boot.main(_argv("retained") + ["--details"], stream=_proof_stream())
    captured = capsys.readouterr()
    _assert_sanitized(captured)
    assert "private-test-value" not in captured.out + captured.err
    assert fake.calls == ["logs", "metrics"]
    return code, json.loads(captured.out)


def test_details_preserve_log_and_label_refusals_without_refetching(monkeypatch, capsys):
    logs = _clean_logs() + [_log_entry("diagnostic-log", "private-test-value")]
    descriptors, pages = _metrics()
    pages[CPU]["timeSeries"][0]["metric"]["labels"]["remote_country"] = "private-test-value"
    code, result = _retained_details(monkeypatch, capsys, _FakeBootExports(
        logs=logs, metrics=(descriptors, pages)))
    assert code == 1 and not result["logs"]["observed"] and not result["metrics"]["observed"]
    assert result["logs"]["unknown_categories"] == 1
    assert result["logs"]["details"]["diagnostic_log_entries"] == 1
    assert result["metrics"]["refused"] is True
    assert result["metrics"]["details"]["unapproved_location_series"] == 1
    assert result["metrics"]["marker_scan"] == "no_match"


@pytest.mark.parametrize("marker", [RANDOM["P06"], FIXED["P07"]])
def test_details_stop_before_summarizing_a_marker_match(monkeypatch, capsys, marker):
    logs = _clean_logs() + [_log_entry("diagnostic-log", _encoded(marker, "gzip"))]
    descriptors, pages = _metrics()
    pages[CPU]["timeSeries"][0]["metric"]["labels"]["remote_country"] = marker
    code, result = _retained_details(monkeypatch, capsys, _FakeBootExports(
        logs=logs, metrics=(descriptors, pages)))
    assert code == 1
    for report in result.values():
        assert report == {"observed": False, "refused": True, "marker_scan": "match"}


def test_details_never_convert_incomplete_input_into_a_clean_scan(monkeypatch, capsys):
    code, result = _retained_details(monkeypatch, capsys, _FakeBootExports(
        logs=[], metrics=([], {"invalid": {"timeSeries": ["private-test-value"]}})))
    assert code == 1
    for report in result.values():
        assert report == {"observed": False, "refused": True, "marker_scan": "incomplete"}


def test_details_are_optional_for_a_valid_observation(monkeypatch, capsys):
    code, result = _retained_details(monkeypatch, capsys, _FakeBootExports())
    assert code == 0
    assert result["logs"]["details"]["diagnostic_log_entries"] == 0
    assert result["metrics"]["details"]["unapproved_location_series"] == 0
    assert all(report["observed"] is True and report["marker_scan"] == "no_match"
               for report in result.values())


def test_timing_details_use_only_the_same_clean_retained_inputs(monkeypatch, capsys):
    fake = _FakeBootExports()
    _install_exports(monkeypatch, fake)
    seen = {}

    def summarize_timing(**kwargs):
        seen.update(kwargs)
        return _timing_summary()

    monkeypatch.setattr(observe_private_boot, "_summarize_timing", summarize_timing)
    code = observe_private_boot.main(
        _argv("retained") + ["--details", "--timing"], stream=_proof_stream())
    captured = capsys.readouterr()
    result = json.loads(captured.out)

    assert code == 0
    assert fake.calls == ["logs", "metrics"]
    assert set(result) == {"logs", "metrics", "timing"}
    assert result["logs"]["observed"] is True
    assert result["metrics"]["observed"] is True
    assert result["timing"] == {"observed": True, **_timing_summary()}
    assert seen == {
        "entries": fake._logs,
        "pages": fake._metrics[1],
        "project": PROJECT,
        "zone": ZONE,
        "instance": INSTANCE,
        "name": NAME,
        "start": START,
        "end": END,
        "runtime": RUNTIME,
    }
    _assert_sanitized(captured)


def test_timing_cli_uses_the_count_only_timing_summary(monkeypatch, capsys):
    fake = _FakeBootExports()
    _install_exports(monkeypatch, fake)
    code = observe_private_boot.main(
        _argv("retained") + ["--details", "--timing"], stream=_proof_stream())
    captured = capsys.readouterr()
    result = json.loads(captured.out)

    assert code == 0
    assert fake.calls == ["logs", "metrics"]
    assert set(result) == {"logs", "metrics", "timing"}
    assert result["timing"]["observed"] is True
    assert result["timing"]["port1_entries"] == 1
    assert set(result["timing"]) == {
        "observed", "port1_entries", "image_event_offset_seconds", "image_signal_span_seconds",
        "runtime_prefix_first_offset_seconds", "runtime_prefix_first_span_seconds",
        "positive_offending_points", "positive_offending_points_vs_runtime_prefix",
    }
    _assert_sanitized(captured)


def test_timing_accepts_conservative_split_image_signal_under_half_second(monkeypatch, capsys):
    fake = _FakeBootExports()
    fake._logs = [
        _log_entry("confidential-space-launcher", "container started", structured=True),
        _log_entry("serialconsole.googleapis.com/serial_port_1_output",
                   "Linux version 1 verified ", timestamp="2026-12-13T14:12:00.000000Z",
                   insert_id="first"),
        _log_entry("serialconsole.googleapis.com/serial_port_1_output",
                   "image " + RUNTIME, timestamp="2026-12-13T14:12:00.300000Z",
                   insert_id="second"),
    ]
    _install_exports(monkeypatch, fake)

    code = observe_private_boot.main(
        _argv("retained") + ["--details", "--timing"], stream=_proof_stream())
    captured = capsys.readouterr()
    result = json.loads(captured.out)

    assert code == 0
    assert result["logs"]["observed"] is True
    assert result["metrics"]["observed"] is True
    assert result["timing"]["observed"] is True
    assert result["timing"]["image_signal_span_seconds"] == 0
    assert result["timing"]["image_event_offset_seconds"] is None
    assert fake.calls == ["logs", "metrics"]
    _assert_sanitized(captured)


@pytest.mark.parametrize("mode,flags", [
    ("serial", ["--details", "--timing"]),
    ("controls", ["--details", "--timing"]),
    ("retained", ["--timing"]),
])
def test_timing_flag_requires_retained_details_before_collection(mode, flags, monkeypatch, capsys):
    fake = _FakeBootExports()
    _install_exports(monkeypatch, fake)
    code = observe_private_boot.main(_argv(mode) + flags, stream=_proof_stream())
    result = json.loads(capsys.readouterr().out)
    assert code == 1
    assert result == {"input": {"observed": False, "refused": True}}
    assert fake.calls == []


@pytest.mark.parametrize("issue", ["marker", "incomplete"])
def test_timing_is_not_called_after_marker_match_or_incomplete_scan(issue, monkeypatch, capsys):
    fake = _FakeBootExports()
    if issue == "marker":
        fake._logs.append(_log_entry("diagnostic-log", _encoded(MARKERS[0], "gzip")))
    else:
        fake._logs = []
    _install_exports(monkeypatch, fake)
    monkeypatch.setattr(observe_private_boot, "_summarize_timing",
                        lambda **_: pytest.fail("timing ran without two clean scans"))

    code = observe_private_boot.main(
        _argv("retained") + ["--details", "--timing"], stream=_proof_stream())
    result = json.loads(capsys.readouterr().out)
    assert code == 1
    assert result["timing"] == {"observed": False, "refused": True}
    assert fake.calls == ["logs", "metrics"]


def test_timing_may_run_after_scanned_metric_refusal_without_promoting_it(monkeypatch, capsys):
    descriptors, pages = _metrics()
    pages[CPU]["timeSeries"][0]["metric"]["labels"]["remote_country"] = "private-test-value"
    fake = _FakeBootExports(metrics=(descriptors, pages))
    _install_exports(monkeypatch, fake)
    calls = []

    def summarize_timing(**kwargs):
        calls.append(kwargs)
        return _timing_summary()

    monkeypatch.setattr(observe_private_boot, "_summarize_timing", summarize_timing)
    code = observe_private_boot.main(
        _argv("retained") + ["--details", "--timing"], stream=_proof_stream())
    captured = capsys.readouterr()
    result = json.loads(captured.out)

    assert code == 1
    assert result["logs"]["observed"] is True
    assert result["metrics"]["observed"] is False and result["metrics"]["refused"] is True
    assert result["timing"]["observed"] is True
    assert len(calls) == 1 and calls[0]["pages"] is pages and calls[0]["entries"] is fake._logs
    assert fake.calls == ["logs", "metrics"]
    assert "private-test-value" not in captured.out + captured.err


def test_timing_exception_and_malformed_result_are_generic_refusals(monkeypatch, capsys):
    for helper in (lambda **_: (_ for _ in ()).throw(RuntimeError("private-test-value")),
                   lambda **_: {"private": "private-test-value"}):
        fake = _FakeBootExports()
        _install_exports(monkeypatch, fake)
        monkeypatch.setattr(observe_private_boot, "_summarize_timing", helper)
        code = observe_private_boot.main(
            _argv("retained") + ["--details", "--timing"], stream=_proof_stream())
        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert code == 1
        assert result["timing"] == {"observed": False, "refused": True}
        assert "private-test-value" not in captured.out + captured.err


def test_channel_controls_live_console_only_uses_same_export(monkeypatch, capsys):
    fake = _control_exports()
    _install_exports(monkeypatch, fake)
    args = _controls_argv()
    args[0] = "serial"
    status = observe_private_boot.main(args + ["--channel-controls"], stream=_proof_stream())
    result = json.loads(capsys.readouterr().out)
    assert set(result) == {"serial", "serial_control"}
    assert result["serial_control"]["observed"] is True
    assert result["serial_control"]["runtime_prefix_observed"] is True
    assert status == int(not result["serial"]["observed"])
    assert fake.calls == ["serial"]


@pytest.mark.parametrize("damage", ["none", "logs", "metrics"])
def test_channel_controls_retained_refusal_is_independent(monkeypatch, capsys, damage):
    fake = _control_exports()
    if damage == "logs":
        fake._logs[0]["resource"]["labels"]["zone"] = "us-central1-c"
    if damage == "metrics":
        fake._metrics[1][CPU]["timeSeries"][0]["resource"]["labels"]["zone"] = "us-central1-c"
    _install_exports(monkeypatch, fake)
    args = _controls_argv()
    args[0] = "retained"
    status = observe_private_boot.main(
        args + ["--details", "--channel-controls"], stream=_proof_stream())
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert set(result) == {"logs", "metrics", "logs_control", "metrics_control"}
    for channel in ("logs", "metrics"):
        report = result[channel + "_control"]
        assert report["observed"] is (damage != channel)
        assert report["refused"] is (damage == channel)
    assert result["logs"]["observed"] is False  # no boot trace in this fixture
    assert status == 1
    assert fake.calls == ["logs", "metrics"]
    _assert_sanitized(captured)


@pytest.mark.parametrize("mode", ["retained", "controls"])
def test_channel_controls_reject_unscoped_modes(mode, monkeypatch, capsys):
    fake = _control_exports()
    _install_exports(monkeypatch, fake)
    assert observe_private_boot.main(_argv(mode) + ["--channel-controls"],
                                     stream=_proof_stream()) == 1
    assert set(json.loads(capsys.readouterr().out)) == {"input"}
    assert fake.calls == []


def _trial_stream(tags):
    return io.BytesIO(_proof_stream().getvalue() + json.dumps(tags).encode() + b"\n")


def test_order_console_matches_only_the_paid_marker(monkeypatch, capsys):
    fake = _control_exports()
    tag = "c7" * 16
    fake._serial = _serial_responses({1: RUNTIME, 4: tag}, name=CONTROL_NAME)
    _install_exports(monkeypatch, fake)
    args = _controls_argv()
    args[0] = "serial"
    status = observe_private_boot.main(
        args + ["--channel-controls", "--orders", "1"], stream=_trial_stream([_sha(tag)]))
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert status == 1 and fake.calls == ["serial"]
    assert result["serial"]["observed"] and result["serial_control"]["observed"]
    assert result["orders"] == {"observed": False, "refused": True, "marker_scan": "match"}
    assert tag not in captured.out + captured.err and _sha(tag) not in captured.out + captured.err


def test_cli_reports_startup_console_match_without_losing_failure_kind(monkeypatch, capsys):
    fake = _control_exports()
    fake._serial = _serial_responses({1: RUNTIME, 2: MARKERS[1]}, name=CONTROL_NAME)
    _install_exports(monkeypatch, fake)
    args = _controls_argv()
    args[0] = "serial"
    assert observe_private_boot.main(
        args + ["--channel-controls"], stream=_proof_stream()) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["serial"]["marker_scan"] == "match"
    assert not result["serial_control"]["observed"]


@pytest.mark.parametrize("tags", [[], ["0" * 64], ["F" * 64], [_sha(MARKERS[0])],
                                   ["1" * 64] * 2, "private-test-value", {"a": 1}])
def test_order_controls_reject_invalid_tags_before_collection(monkeypatch, capsys, tags):
    fake = _control_exports()
    _install_exports(monkeypatch, fake)
    args = _controls_argv()
    args[0] = "serial"
    assert observe_private_boot.main(
        args + ["--channel-controls", "--orders", "1"], stream=_trial_stream(tags)) == 1
    captured = capsys.readouterr()
    assert set(json.loads(captured.out)) == {"input"}
    assert "private-test-value" not in captured.out and fake.calls == []


def test_retained_observations_share_inputs_and_never_upgrade_refusal(monkeypatch, capsys):
    fake = _control_exports()
    _install_exports(monkeypatch, fake)
    args = _controls_argv()
    args[0] = "retained"
    paid = [_sha("d3" * 16)]
    calls = []

    def scoped(**kwargs):
        assert kwargs["pages"] is fake._metrics[1]
        assert kwargs["entries"] is fake._logs
        assert kwargs["descriptors"] is fake._metrics[0]
        calls.append("scope")
        return {"scope_observed": True}

    def orders(**kwargs):
        assert kwargs["fingerprints"] == paid
        assert kwargs["entries"] is fake._logs
        assert kwargs["pages"] is fake._metrics[1]
        calls.append("orders")
        return {"matches": 0}

    monkeypatch.setattr(observe_private_boot, "_h100_scope", scoped, raising=False)
    monkeypatch.setattr(observe_private_boot, "_order_retained", orders, raising=False)
    status = observe_private_boot.main(
        args + ["--details", "--channel-controls", "--h100-scope", "--orders", "1"],
        stream=_trial_stream(paid))
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert status == 1 and fake.calls == ["logs", "metrics"]
    assert not result["logs"]["observed"]
    assert sorted(calls) == ["orders", "scope"]
    assert result["h100_scope"]["observed"] and result["orders"]["observed"]
    assert paid[0] not in captured.out + captured.err


@pytest.mark.parametrize("mode,options", [
    ("serial", ["--orders", "1"]),
    ("serial", ["--channel-controls", "--h100-scope"]),
    ("retained", ["--channel-controls", "--orders", "1"]),
    ("retained", ["--details", "--h100-scope"]),
    ("controls", ["--orders", "1"]),
    ("serial", ["--channel-controls", "--orders", "2"]),
    ("serial", ["--channel-controls", "--orders", "9"]),
])
def test_order_scope_refuses_invalid_mode_or_duplicate_before_collection(
        mode, options, monkeypatch, capsys):
    fake = _control_exports()
    _install_exports(monkeypatch, fake)
    args = _controls_argv()
    args[0] = mode
    stream = _trial_stream(["3" * 64] * (2 if options[-1] == "2" else 1))
    assert observe_private_boot.main(args + options, stream=stream) == 1
    assert json.loads(capsys.readouterr().out) == {"input": {"observed": False, "refused": True}}
    assert fake.calls == []


@pytest.mark.parametrize("mode,leak", [("serial", False), ("retained", False),
                                        ("retained", True)])
def test_order_review_integration_preserves_each_channel_result(mode, leak, monkeypatch, capsys):
    fake = _control_exports()
    marker = "e7" * 16
    if leak:
        fake._logs.append(_log_entry("confidential-space-launcher", _encoded(marker, "base64")))
    tags = [_sha("d3" * 16), _sha(marker)]
    _install_exports(monkeypatch, fake)
    args = _controls_argv()
    args[0] = mode
    if mode == "retained":
        args += ["--details", "--h100-scope"]
    code = observe_private_boot.main(args + ["--channel-controls", "--orders", "2"],
                                     stream=_trial_stream(tags))
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert fake.calls == (["serial"] if mode == "serial" else ["logs", "metrics"])
    assert report["orders"]["observed"] is (not leak)
    assert report["orders"]["marker_scan"] == ("match" if leak else "no_match")
    if mode == "retained":
        assert not report["h100_scope"]["observed"]  # only a few metric types in this fixture
        assert code == 1
    else:
        assert code == 0
    assert all(value not in captured.out + captured.err for value in [marker, *tags])
    _assert_sanitized(captured)
