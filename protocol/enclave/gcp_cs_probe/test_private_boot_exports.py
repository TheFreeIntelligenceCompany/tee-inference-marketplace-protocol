import json
import sys
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, ".")
from private_boot_exports import BootExports


PROJECT = "timp-h100-test-261212-4afe"
PROJECT_NUMBER = "226242297386"
ZONE = "us-central1-a"
NAME = "timp-priv-4afe-40"
INSTANCE = "6011762591657001621"
START = "2026-12-14T01:10:00Z"
END = "2026-12-14T02:00:00Z"
TOKEN = "synthetic-access-token-never-print"


def client(**changes):
    values = dict(project=PROJECT, project_number=PROJECT_NUMBER, zone=ZONE,
                  name=NAME, instance=INSTANCE, start=START, end=END)
    values.update(changes)
    return BootExports(**values)


def success(stdout):
    class Result:
        returncode = 0
        stderr = b""

        def __init__(self, data):
            self.stdout = data

    return Result(stdout)


def install_gcloud(monkeypatch, *, instance_ids=None):
    calls = []
    ids = list(instance_ids or [INSTANCE] * 20)

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        if argv[1:3] == ["projects", "describe"]:
            return success(json.dumps({"projectId": PROJECT,
                                       "projectNumber": PROJECT_NUMBER}).encode())
        if argv[1:3] == ["compute", "instances"]:
            instance_id = ids.pop(0)
            return success(json.dumps({"name": NAME, "id": instance_id,
                                       "zone": "https://www.googleapis.com/compute/v1/projects/"
                                               + PROJECT + "/zones/" + ZONE,
                                       "selfLink": "https://www.googleapis.com/compute/v1/projects/"
                                                   + PROJECT + "/zones/" + ZONE
                                                   + "/instances/" + NAME}).encode())
        if argv[1:3] == ["auth", "print-access-token"]:
            return success((TOKEN + "\n").encode())
        raise AssertionError("unexpected gcloud operation")

    monkeypatch.setattr("private_boot_exports.subprocess.run", run)
    return calls


class FakeResponse:
    def __init__(self, body, status=200):
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.status = status

    def read(self, size=-1):
        return self.body if size < 0 else self.body[:size]


class FakeHTTPS:
    def __init__(self, responses, requests):
        self.responses = responses
        self.requests = requests

    def __call__(self, host, timeout=0):
        owner = self

        class Connection:
            def __init__(self):
                self.host = host
                self.request_data = None

            def request(self, method, path, body=None, headers=None):
                self.request_data = (method, path, body, headers or {})
                owner.requests.append((host, timeout, method, path, body, headers or {}))

            def getresponse(self):
                if not owner.responses:
                    raise AssertionError("no fake response queued")
                return owner.responses.pop(0)

            def close(self):
                pass

        return Connection()


def serial_response(port, contents="boot marker synthetic"):
    return {
        "kind": "compute#serialPortOutput",
        "contents": contents,
        "start": "0",
        "next": str(len(contents.encode("utf-8"))),
        "selfLink": ("https://www.googleapis.com/compute/v1/projects/" + PROJECT +
                     "/zones/" + ZONE + "/instances/" + NAME +
                     "/serialPort?port=" + str(port)),
    }


def metric_descriptor(kind, resource="gce_instance"):
    return {"type": kind, "metricKind": "GAUGE", "valueType": "DOUBLE",
            "unit": "1", "monitoredResourceTypes": [resource]}


def metric_row(kind, value, start=START, end="2026-12-14T01:11:00Z"):
    return {
        "metric": {"type": kind, "labels": {}},
        "resource": {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE}},
        "metricKind": "GAUGE", "valueType": "DOUBLE", "unit": "1",
        "points": [{"interval": {"startTime": start, "endTime": end},
                    "value": {"doubleValue": value}}],
    }


@pytest.mark.parametrize("change", [
    {"project": "../wrong-project"}, {"project_number": "not-a-number"},
    {"zone": "us-central1-a?bad=1"}, {"name": "bad/name"},
    {"instance": "12\nprojects/other"},
    {"start": "2026-12-14T00:00:00Z", "end": "2026-12-14T01:00:01Z"},
    {"start": "2026-12-14T02:00:00Z", "end": "2026-12-14T01:00:00Z"},
    {"start": "not-utc"},
])
def test_constructor_rejects_invalid_scope_or_window(change):
    with pytest.raises(ValueError):
        client(**change)


def test_constructor_accepts_exactly_sixty_minutes():
    assert client(start="2026-12-14T01:00:00Z", end="2026-12-14T02:00:00Z")


def test_logs_exhausts_pages_including_empty_intermediate_page(monkeypatch):
    calls = install_gcloud(monkeypatch)
    requests = []
    responses = [
        FakeResponse({"entries": [], "nextPageToken": "page-a"}),
        FakeResponse({"entries": [{"logName": "projects/" + PROJECT + "/logs/sample",
                                    "timestamp": "2026-12-14T01:11:00Z",
                                    "textPayload": "synthetic"}],
                      "nextPageToken": "page-b"}),
        FakeResponse({"entries": [{"logName": "projects/" + PROJECT + "/logs/sample",
                                    "timestamp": "2026-12-14T01:12:00Z",
                                    "textPayload": "synthetic"}]}),
    ]
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS(responses, requests))

    result = client().logs()

    assert len(result) == 2
    assert len(requests) == 3
    assert all(host == "logging.googleapis.com" and method == "POST"
               for host, _, method, *_ in requests)
    bodies = [json.loads(request[4]) for request in requests]
    assert all(body["resourceNames"] == ["projects/" + PROJECT] for body in bodies)
    assert all(body["pageSize"] == 1000 for body in bodies)
    assert [body.get("pageToken") for body in bodies] == [None, "page-a", "page-b"]
    assert all(body["filter"] == 'timestamp >= "' + START + '" AND timestamp < "' + END + '"'
               for body in bodies)
    assert all(request[5]["Authorization"] == "Bearer " + TOKEN for request in requests)
    assert all(argv[0] == "/opt/homebrew/bin/gcloud" for argv, _ in calls)
    assert not any(argv[1:3] == ["compute", "instances"] for argv, _ in calls)


def test_logs_rejects_wrong_project_time_and_unexpected_fields(monkeypatch):
    install_gcloud(monkeypatch)
    requests = []
    bad = {"entries": [{"logName": "projects/other/logs/sample",
                        "timestamp": "2026-12-14T01:11:00Z"}]}
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS([FakeResponse(bad)], requests))
    with pytest.raises(ValueError, match="log"):
        client().logs()
    assert TOKEN not in str(sys.exc_info()[1])


@pytest.mark.parametrize("payload", [
    b"not-json " + TOKEN.encode(),
    {"entries": [], "unexpected": "private response " + TOKEN},
    {"entries": [{"logName": "projects/" + PROJECT + "/logs/sample",
                  "timestamp": "2026-12-14T02:00:00Z"}]},
])
def test_logs_fail_closed_on_malformed_or_unexpected_responses(monkeypatch, payload):
    install_gcloud(monkeypatch)
    requests = []
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS([FakeResponse(payload)], requests))
    with pytest.raises(ValueError) as error:
        client().logs()
    assert TOKEN not in str(error.value)


def test_http_errors_do_not_include_provider_body_or_token(monkeypatch):
    install_gcloud(monkeypatch)
    requests = []
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS([FakeResponse({"error": TOKEN}, status=403)], requests))
    with pytest.raises(ValueError) as error:
        client().logs()
    assert TOKEN not in str(error.value)


def test_logs_rejects_partial_or_duplicate_page(monkeypatch):
    install_gcloud(monkeypatch)
    requests = []
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS([FakeResponse({"entries": [], "nextPageToken": "repeat"}),
                                   FakeResponse({"entries": [], "nextPageToken": "repeat"})], requests))
    with pytest.raises(ValueError):
        client().logs()


def test_logs_scans_other_vm_records_but_rejects_other_project(monkeypatch):
    install_gcloud(monkeypatch)
    requests = []
    row = {"logName": "projects/" + PROJECT + "/logs/sample",
           "timestamp": "2026-12-14T01:11:00Z",
           "resource": {"type": "gce_instance", "labels": {
               "project_id": PROJECT, "instance_id": "42", "zone": ZONE}},
           "textPayload": "synthetic from a different VM"}
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS([FakeResponse({"entries": [row]})], requests))
    assert client().logs() == [row]

    install_gcloud(monkeypatch)
    requests = []
    bad = dict(row)
    bad["resource"] = {"type": "gce_instance", "labels": {
        "project_id": "other", "instance_id": "42", "zone": ZONE}}
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS([FakeResponse({"entries": [bad]})], requests))
    with pytest.raises(ValueError, match="resource scope"):
        client().logs()


def test_serial_returns_exact_four_responses_and_checks_identity_before_and_after(monkeypatch):
    calls = install_gcloud(monkeypatch)
    requests = []
    responses = [FakeResponse(serial_response(port)) for port in range(1, 5)]
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS(responses, requests))

    result = client().serial()

    assert set(result) == {1, 2, 3, 4}
    assert all(result[port]["kind"] == "compute#serialPortOutput" for port in result)
    assert [urlsplit(req[3]).query for req in requests] == [
        "port=1&start=0", "port=2&start=0", "port=3&start=0", "port=4&start=0"]
    assert all(req[0] == "compute.googleapis.com" and req[2] == "GET" for req in requests)
    instance_checks = [argv for argv, _ in calls if argv[1:3] == ["compute", "instances"]]
    assert len(instance_checks) == 2


def test_serial_rejects_instance_change_after_reads(monkeypatch):
    install_gcloud(monkeypatch, instance_ids=[INSTANCE, "99"])
    requests = []
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS([FakeResponse(serial_response(port)) for port in range(1, 5)], requests))
    with pytest.raises(ValueError, match="instance"):
        client().serial()


def test_serial_rejects_wrong_instance_before_http(monkeypatch):
    install_gcloud(monkeypatch, instance_ids=["99"])
    requests = []
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS([], requests))
    with pytest.raises(ValueError, match="instance"):
        client().serial()
    assert requests == []


def test_serial_sanitizes_malformed_self_link(monkeypatch):
    install_gcloud(monkeypatch)
    requests = []
    row = serial_response(1)
    row["selfLink"] = "https://[private-response"
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS([FakeResponse(row)], requests))
    with pytest.raises(ValueError) as error:
        client().serial()
    assert "private-response" not in str(error.value)


def test_metrics_exhausts_descriptor_pages_and_series_pages(monkeypatch):
    install_gcloud(monkeypatch)
    requests = []
    cpu = "compute.googleapis.com/instance/cpu/utilization"
    net = "compute.googleapis.com/instance/network/received_bytes_count"
    responses = [
        FakeResponse({"metricDescriptors": [metric_descriptor(cpu)], "nextPageToken": "desc-2"}),
        FakeResponse({"metricDescriptors": [metric_descriptor(net),
                                             metric_descriptor("custom.googleapis.com/other", "other")] }),
        FakeResponse({"timeSeries": [metric_row(cpu, 0.1)], "unit": "1"}),
        FakeResponse({"timeSeries": [metric_row(net, 2)], "unit": "1",
                      "nextPageToken": "series-2"}),
        FakeResponse({"timeSeries": [metric_row(net, 3, end="2026-12-14T01:12:00Z")],
                      "unit": "1"}),
    ]
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS(responses, requests))

    descriptors, pages = client().metrics()

    assert len(descriptors) == 3
    assert set(pages) == {cpu, net}
    assert len(pages[net]["timeSeries"]) == 1
    assert [point["value"]["doubleValue"] for point in pages[net]["timeSeries"][0]["points"]] == [2, 3]
    metric_requests = [req for req in requests if req[0] == "monitoring.googleapis.com"
                       and "timeSeries" in req[3]]
    assert len(metric_requests) == 3
    query = parse_qs(urlsplit(metric_requests[0][3]).query)
    assert query["interval.startTime"] == [START]
    assert query["interval.endTime"] == [END]
    assert query["view"] == ["FULL"]
    assert "resource.labels.instance_id = \"" + INSTANCE + "\"" in query["filter"][0]


def test_metrics_rejects_unscoped_rows_and_partial_pages(monkeypatch):
    install_gcloud(monkeypatch)
    requests = []
    kind = "compute.googleapis.com/instance/cpu/utilization"
    wrong = metric_row(kind, 0.1)
    wrong["resource"]["labels"]["project_id"] = "other"
    responses = [FakeResponse({"metricDescriptors": [metric_descriptor(kind)]}),
                 FakeResponse({"timeSeries": [wrong]})]
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS(responses, requests))
    with pytest.raises(ValueError, match="metric"):
        client().metrics()

    install_gcloud(monkeypatch)
    requests = []
    responses = [FakeResponse({"metricDescriptors": [metric_descriptor(kind)]}),
                 FakeResponse({"timeSeries": [], "nextPageToken": "unhandled"})]
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS(responses, requests))
    with pytest.raises(ValueError):
        client().metrics()


def test_retained_logs_and_metrics_only_require_project_verification(monkeypatch):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[1:3] == ["projects", "describe"]:
            return success(json.dumps({"projectId": PROJECT,
                                       "projectNumber": PROJECT_NUMBER}).encode())
        if argv[1:3] == ["auth", "print-access-token"]:
            return success((TOKEN + "\n").encode())
        if argv[1:3] == ["compute", "instances"]:
            raise RuntimeError("deleted instance detail")
        raise AssertionError("unexpected gcloud operation")

    monkeypatch.setattr("private_boot_exports.subprocess.run", run)
    requests = []
    responses = [
        FakeResponse({"entries": []}),
        FakeResponse({"metricDescriptors": [metric_descriptor(
            "custom.googleapis.com/other", "other")]}),
    ]
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS(responses, requests))
    assert client().logs() == []
    descriptors, pages = client().metrics()
    assert len(descriptors) == 1 and pages == {}
    assert not any(argv[1:3] == ["compute", "instances"] for argv in calls)


def test_wrong_project_and_instance_are_rejected_before_http(monkeypatch):
    def wrong_project(argv, **kwargs):
        return success(json.dumps({"projectId": "wrong-project",
                                   "projectNumber": PROJECT_NUMBER}).encode())

    monkeypatch.setattr("private_boot_exports.subprocess.run", wrong_project)
    requests = []
    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection",
                        FakeHTTPS([], requests))
    with pytest.raises(ValueError, match="project"):
        client().serial()
    assert requests == []


def test_unexpected_transport_error_is_sanitized(monkeypatch):
    install_gcloud(monkeypatch)

    class BrokenHTTPS:
        def __init__(self, *args, **kwargs):
            raise RuntimeError("sensitive response " + TOKEN)

    monkeypatch.setattr("private_boot_exports.http.client.HTTPSConnection", BrokenHTTPS)
    with pytest.raises(ValueError) as error:
        client().serial()
    assert TOKEN not in str(error.value)
