"""Bounded, read-only Google Cloud exports for a synthetic boot observation.

This collector returns raw responses to its caller in memory. It never writes
or prints credentials, log entries, serial output, or metric data.
"""

import http.client
import json
import re
import subprocess
from urllib.parse import urlencode, urlsplit

from private_log_scan import _parse_export
from private_log_window import _timestamp


_GCLOUD = "/opt/homebrew/bin/gcloud"
_LOGGING_HOST = "logging.googleapis.com"
_MONITORING_HOST = "monitoring.googleapis.com"
_COMPUTE_HOST = "compute.googleapis.com"
_ALLOWED_HOSTS = {_LOGGING_HOST, _MONITORING_HOST, _COMPUTE_HOST}

_PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]\Z")
_NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,19})\Z")
_ZONE = re.compile(r"[a-z]+-[a-z0-9]+-[a-z]\Z")
_NAME = re.compile(r"[a-z]([-a-z0-9]{0,61}[a-z0-9])?\Z")
_METRIC_TYPE = re.compile(r"[A-Za-z0-9_./-]{1,196}\Z")
_UTC = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,9})?Z\Z"
)

_MAX_WINDOW_NS = 60 * 60 * 1_000_000_000
_MAX_CLI_BYTES = 1 * 1024 * 1024
_MAX_TOKEN_BYTES = 8192
_MAX_SERIAL_BYTES = 8 * 1024 * 1024
_MAX_LOG_PAGE_BYTES = 8 * 1024 * 1024
_MAX_LOG_BYTES = 64 * 1024 * 1024
_MAX_LOG_ENTRIES = 50_000
_LOG_PAGE_SIZE = 1000
_MAX_LOG_PAGES = 50
_MAX_MONITORING_PAGE_BYTES = 8 * 1024 * 1024
_MAX_MONITORING_BYTES = 64 * 1024 * 1024
_MAX_DESCRIPTOR_COUNT = 10_000
_MAX_DESCRIPTOR_PAGES = 10
_MAX_GCE_METRIC_TYPES = 120
_MAX_SERIES_PAGE_SIZE = 10_000
_MAX_SERIES_PAGES_PER_TYPE = 10
_MAX_SERIES_ROWS = 5000
_MAX_SERIES_POINTS = 20_000


class _BootExportError(ValueError):
    """A safe failure category with no provider response attached."""


def _fail(message):
    raise _BootExportError(message) from None


def _json_bytes(value):
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        _fail("Google API request is invalid")


class BootExports:
    """Collect one bounded project interval and one exact Compute instance.

    ``project``, ``project_number``, ``zone``, ``name``, ``instance``,
    ``start`` and ``end`` are plain identifiers or UTC timestamps. The class
    does not accept URLs, arbitrary filters, credentials, or log destinations.
    """

    def __init__(self, *, project, project_number, zone, name, instance, start, end):
        if (not isinstance(project, str) or not _PROJECT.fullmatch(project)
                or not isinstance(project_number, str)
                or not _NUMBER.fullmatch(project_number)
                or not isinstance(zone, str) or not _ZONE.fullmatch(zone)
                or not isinstance(name, str) or not _NAME.fullmatch(name)
                or not isinstance(instance, str) or not _NUMBER.fullmatch(instance)
                or not isinstance(start, str) or not _UTC.fullmatch(start)
                or not isinstance(end, str) or not _UTC.fullmatch(end)):
            _fail("invalid boot export scope")
        try:
            start_ns = _timestamp(start)
            end_ns = _timestamp(end)
        except Exception:
            _fail("invalid boot export interval")
        if not start_ns < end_ns or end_ns - start_ns > _MAX_WINDOW_NS:
            _fail("invalid boot export interval")
        self.project = project
        self.project_number = project_number
        self.zone = zone
        self.name = name
        self.instance = instance
        self.start = start
        self.end = end

    def _gcloud(self, *args, project_flag=True, max_bytes=_MAX_CLI_BYTES):
        command = [_GCLOUD, *args]
        if project_flag:
            command.append("--project=" + self.project)
        command.extend(("--quiet",))
        try:
            result = subprocess.run(command, capture_output=True, timeout=30, check=False)
            if result.returncode != 0 or not isinstance(result.stdout, bytes):
                _fail("Google Cloud CLI request failed")
            if len(result.stdout) > max_bytes:
                _fail("Google Cloud CLI response exceeded its bound")
            return result.stdout
        except _BootExportError:
            raise
        except Exception:
            _fail("Google Cloud CLI request failed")

    def _access_token(self):
        raw = self._gcloud("auth", "print-access-token", project_flag=False,
                           max_bytes=_MAX_TOKEN_BYTES)
        try:
            token = raw.decode("ascii").strip()
        except UnicodeDecodeError:
            _fail("Google Cloud authentication unavailable")
        if (not token or len(token) > _MAX_TOKEN_BYTES
                or any(char.isspace() for char in token)):
            _fail("Google Cloud authentication unavailable")
        return token

    def _verify_project(self):
        try:
            project_raw = self._gcloud("projects", "describe", self.project,
                                       "--format=json")
            project = _parse_export(project_raw)
            number = project.get("projectNumber")
            if (project.get("projectId") != self.project
                    or str(number) != self.project_number):
                _fail("Google Cloud project did not match")
        except _BootExportError:
            raise
        except Exception:
            _fail("Google Cloud project verification failed")

    def _verify_instance(self):
        try:
            instance_raw = self._gcloud("compute", "instances", "describe", self.name,
                                        "--zone=" + self.zone, "--format=json")
            instance = _parse_export(instance_raw)
            zone = instance.get("zone")
            expected_zone_path = ("/compute/v1/projects/" + self.project + "/zones/"
                                  + self.zone)
            expected_self_link = expected_zone_path + "/instances/" + self.name
            self_link = instance.get("selfLink")
            try:
                zone_path = urlsplit(zone).path.rstrip("/") if isinstance(zone, str) else ""
                instance_path = (urlsplit(self_link).path.rstrip("/")
                                 if isinstance(self_link, str) else "")
            except Exception:
                _fail("Google Cloud instance verification failed")
            if (instance.get("name") != self.name
                    or str(instance.get("id")) != self.instance
                    or zone_path != expected_zone_path
                    or instance_path != expected_self_link):
                _fail("Google Cloud instance did not match")
        except _BootExportError:
            raise
        except Exception:
            _fail("Google Cloud instance verification failed")

    def _verify_target(self):
        self._verify_project()
        self._verify_instance()

    @staticmethod
    def _request_json(host, method, path, *, token, body=None, max_bytes):
        if host not in _ALLOWED_HOSTS or method not in ("GET", "POST"):
            _fail("Google API request scope is invalid")
        headers = {"Authorization": "Bearer " + token}
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            connection = http.client.HTTPSConnection(host, timeout=25)
            try:
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                if response.status != 200:
                    _fail("Google API request failed")
                raw = response.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    _fail("Google API response exceeded its bound")
            finally:
                connection.close()
            payload = _parse_export(raw)
            if not isinstance(payload, dict):
                _fail("Google API response is invalid")
            return payload, len(raw)
        except _BootExportError:
            raise
        except Exception:
            _fail("Google API request failed")

    @staticmethod
    def _page_token(value, seen):
        if value is None or value == "":
            return None
        if (not isinstance(value, str) or len(value) > _MAX_TOKEN_BYTES
                or value in seen):
            _fail("Google API pagination is incomplete")
        seen.add(value)
        return value

    def serial(self):
        """Return the four initial serial-port responses for the pinned VM."""
        self._verify_target()
        token = self._access_token()
        responses = {}
        base = ("/compute/v1/projects/" + self.project + "/zones/" + self.zone
                + "/instances/" + self.name + "/serialPort")
        try:
            for port in range(1, 5):
                path = base + "?" + urlencode({"port": port, "start": 0})
                row, _ = self._request_json(
                    _COMPUTE_HOST, "GET", path, token=token,
                    max_bytes=_MAX_SERIAL_BYTES)
                if set(row) != {"kind", "contents", "start", "next", "selfLink"}:
                    _fail("serial-port response is incomplete")
                if row["kind"] != "compute#serialPortOutput":
                    _fail("serial-port response is invalid")
                if (not isinstance(row["contents"], str)
                        or not isinstance(row["start"], str)
                        or not isinstance(row["next"], str)
                        or not re.fullmatch(r"0|[1-9][0-9]{0,18}", row["next"])
                        or row["start"] != "0"):
                    _fail("serial-port response is invalid")
                self_link = row["selfLink"]
                if not isinstance(self_link, str):
                    _fail("serial-port response is invalid")
                try:
                    parsed = urlsplit(self_link)
                    hostname = parsed.hostname
                    port_number = parsed.port
                except Exception:
                    _fail("serial-port response scope did not match")
                allowed_query = {
                    "", "port=" + str(port), "port=" + str(port) + "&start=0",
                    "start=0&port=" + str(port),
                }
                if (parsed.scheme != "https" or hostname not in
                        (_COMPUTE_HOST, "www.googleapis.com")
                        or parsed.username or parsed.password or port_number
                        or parsed.fragment or parsed.path not in (base, base + "Output")
                        or parsed.query not in allowed_query):
                    _fail("serial-port response scope did not match")
                responses[port] = row
        except _BootExportError:
            raise
        except Exception:
            _fail("serial-port response is incomplete")
        self._verify_target()
        return responses

    def logs(self):
        """Return all project log entries in the bounded UTC interval."""
        self._verify_project()
        token = self._access_token()
        params = {
            "resourceNames": ["projects/" + self.project],
            "filter": 'timestamp >= "' + self.start + '" AND timestamp < "' + self.end + '"',
            "orderBy": "timestamp asc",
            "pageSize": _LOG_PAGE_SIZE,
        }
        seen_tokens = set()
        records = []
        total_bytes = 0
        try:
            for _ in range(_MAX_LOG_PAGES):
                payload, byte_count = self._request_json(
                    _LOGGING_HOST, "POST", "/v2/entries:list", token=token,
                    body=_json_bytes(params), max_bytes=_MAX_LOG_PAGE_BYTES)
                total_bytes += byte_count
                if total_bytes > _MAX_LOG_BYTES:
                    _fail("log export exceeded its bound")
                if set(payload) - {"entries", "nextPageToken"}:
                    _fail("log export response is incomplete")
                rows = payload.get("entries", [])
                if not isinstance(rows, list) or len(rows) > _LOG_PAGE_SIZE:
                    _fail("log export response is invalid")
                if len(records) + len(rows) > _MAX_LOG_ENTRIES:
                    _fail("log export exceeded its entry bound")
                for row in rows:
                    if not isinstance(row, dict) or not row:
                        _fail("log export contains an invalid entry")
                    log_name = row.get("logName")
                    stamp = row.get("timestamp")
                    if (not isinstance(log_name, str)
                            or not log_name.startswith("projects/" + self.project + "/logs/")
                            or not isinstance(stamp, str)):
                        _fail("log export scope did not match")
                    stamp_ns = _timestamp(stamp)
                    if not _timestamp(self.start) <= stamp_ns < _timestamp(self.end):
                        _fail("log export interval did not match")
                    resource = row.get("resource")
                    if resource is not None:
                        if not isinstance(resource, dict):
                            _fail("log export resource is invalid")
                        labels = resource.get("labels")
                        if labels is not None and not isinstance(labels, dict):
                            _fail("log export resource is invalid")
                        resource_project = labels.get("project_id") if labels is not None else None
                        if resource_project is not None and resource_project != self.project:
                            _fail("log export resource scope did not match")
                        if resource.get("type") == "gce_instance":
                            resource_instance = labels.get("instance_id") if labels is not None else None
                            if (resource_project != self.project
                                    or not isinstance(resource_instance, str)
                                    or not _NUMBER.fullmatch(resource_instance)):
                                _fail("log export VM scope is invalid")
                records.extend(rows)
                next_token = self._page_token(payload.get("nextPageToken"), seen_tokens)
                if next_token is None:
                    return records
                params["pageToken"] = next_token
        except _BootExportError:
            raise
        except Exception:
            _fail("log export is incomplete")
        _fail("log export exceeded its page bound")

    def metrics(self):
        """Return active descriptors and complete FULL series for this instance."""
        self._verify_project()
        token = self._access_token()
        descriptor_path = "/v3/projects/" + self.project + "/metricDescriptors"
        descriptor_params = {"activeOnly": "true", "pageSize": 1000}
        descriptors = []
        seen_descriptor_tokens = set()
        seen_types = set()
        total_bytes = 0
        try:
            for _ in range(_MAX_DESCRIPTOR_PAGES):
                payload, byte_count = self._request_json(
                    _MONITORING_HOST, "GET",
                    descriptor_path + "?" + urlencode(descriptor_params),
                    token=token, max_bytes=_MAX_MONITORING_PAGE_BYTES)
                total_bytes += byte_count
                if total_bytes > _MAX_MONITORING_BYTES:
                    _fail("metric export exceeded its byte bound")
                if set(payload) - {"metricDescriptors", "nextPageToken"}:
                    _fail("metric descriptor response is incomplete")
                rows = payload.get("metricDescriptors", [])
                if not isinstance(rows, list):
                    _fail("metric descriptor response is invalid")
                if len(descriptors) + len(rows) > _MAX_DESCRIPTOR_COUNT:
                    _fail("metric descriptor export exceeded its bound")
                for row in rows:
                    if not isinstance(row, dict):
                        _fail("metric descriptor is invalid")
                    kind = row.get("type")
                    resources = row.get("monitoredResourceTypes", [])
                    if (not isinstance(kind, str) or not _METRIC_TYPE.fullmatch(kind)
                            or not isinstance(resources, list)
                            or any(not isinstance(item, str) for item in resources)
                            or kind in seen_types):
                        _fail("metric descriptor is invalid")
                    seen_types.add(kind)
                descriptors.extend(rows)
                next_token = self._page_token(payload.get("nextPageToken"),
                                              seen_descriptor_tokens)
                if next_token is None:
                    break
                descriptor_params["pageToken"] = next_token
            else:
                _fail("metric descriptor export exceeded its page bound")

            metric_types = [row["type"] for row in descriptors
                            if "gce_instance" in row.get("monitoredResourceTypes", [])]
            if len(metric_types) > _MAX_GCE_METRIC_TYPES:
                _fail("active metric type count exceeded its bound")

            pages = {}
            total_rows = 0
            total_points = 0
            for kind in sorted(metric_types):
                params = {
                    "filter": ('metric.type = "' + kind + '" AND resource.type = "gce_instance" '
                               'AND resource.labels.instance_id = "' + self.instance + '"'),
                    "interval.startTime": self.start,
                    "interval.endTime": self.end,
                    "view": "FULL",
                    "pageSize": _MAX_SERIES_PAGE_SIZE,
                }
                page_tokens = set()
                rows_by_key = {}
                point_keys = set()
                page_unit = None
                page_count = 0
                while True:
                    series_path = ("/v3/projects/" + self.project + "/timeSeries?"
                                   + urlencode(params))
                    payload, byte_count = self._request_json(
                        _MONITORING_HOST, "GET", series_path, token=token,
                        max_bytes=_MAX_MONITORING_PAGE_BYTES)
                    total_bytes += byte_count
                    if total_bytes > _MAX_MONITORING_BYTES:
                        _fail("metric export exceeded its byte bound")
                    page_count += 1
                    if page_count > _MAX_SERIES_PAGES_PER_TYPE:
                        _fail("metric series exceeded its page bound")
                    if set(payload) - {"timeSeries", "nextPageToken", "unit"}:
                        _fail("metric series response is incomplete")
                    response_unit = payload.get("unit")
                    if response_unit is not None:
                        if not isinstance(response_unit, str):
                            _fail("metric series unit is invalid")
                        if page_unit is not None and response_unit != page_unit:
                            _fail("metric series unit changed between pages")
                        page_unit = response_unit
                    series = payload.get("timeSeries", [])
                    if not isinstance(series, list):
                        _fail("metric series response is invalid")
                    for row in series:
                        if not isinstance(row, dict):
                            _fail("metric series row is invalid")
                        metric = row.get("metric")
                        resource = row.get("resource")
                        if (not isinstance(metric, dict) or metric.get("type") != kind
                                or not isinstance(resource, dict)
                                or resource.get("type") != "gce_instance"
                                or not isinstance(resource.get("labels"), dict)
                                or resource["labels"].get("project_id") != self.project
                                or resource["labels"].get("instance_id") != self.instance
                                or resource["labels"].get("zone") != self.zone
                                or not isinstance(row.get("points"), list)):
                            _fail("metric series scope did not match")
                        identity = dict(row)
                        points = identity.pop("points")
                        try:
                            key = json.dumps(identity, sort_keys=True, separators=(",", ":"),
                                             allow_nan=False)
                        except (TypeError, ValueError, RecursionError):
                            _fail("metric series identity is invalid")
                        existing = rows_by_key.get(key)
                        if existing is None:
                            existing = dict(row)
                            existing["points"] = []
                            rows_by_key[key] = existing
                            total_rows += 1
                            if total_rows > _MAX_SERIES_ROWS:
                                _fail("metric series count exceeded its bound")
                        for point in points:
                            if not isinstance(point, dict):
                                _fail("metric series point is invalid")
                            try:
                                canonical_point = json.dumps(
                                    point, sort_keys=True, separators=(",", ":"),
                                    allow_nan=False)
                            except (TypeError, ValueError, RecursionError):
                                _fail("metric series point is invalid")
                            point_key = (key, canonical_point)
                            if point_key in point_keys:
                                _fail("metric series contains a duplicate point")
                            point_keys.add(point_key)
                            existing["points"].append(point)
                            total_points += 1
                            if total_points > _MAX_SERIES_POINTS:
                                _fail("metric point count exceeded its bound")
                    page_token = self._page_token(payload.get("nextPageToken"), page_tokens)
                    if page_token is None:
                        break
                    params["pageToken"] = page_token
                page = {"timeSeries": list(rows_by_key.values())}
                if page_unit is not None:
                    page["unit"] = page_unit
                pages[kind] = page
        except _BootExportError:
            raise
        except Exception:
            _fail("metric export is incomplete")
        return descriptors, pages
