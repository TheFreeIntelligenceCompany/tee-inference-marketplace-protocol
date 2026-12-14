"""Offline review of bounded Cloud Logging routing and access snapshots.

The collector must authenticate each API response, exhaust pagination, and
combine each list's pages into one response with no ``nextPageToken``. The
``in_scope=ALL`` sink query only exposes project sinks and intercepting
ancestor sinks; a present parent therefore remains explicitly unassessed.
IAM is compared for change and public grants only. This module does not decide
whether any named principal is an approved reader or provide a complete audit.
"""

import json
import math
import re
from collections.abc import Mapping


MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_NODES = 30_000
MAX_DEPTH = 20
MAX_STRING_CHARS = 16_384
MAX_LIST_ITEMS = 512

_PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]\Z")
_INSTANCE = re.compile(r"(?:0|[1-9][0-9]{0,19})\Z")
_PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})
_SNAPSHOT_KEYS = frozenset({
    "project", "instance", "parent_present", "sinks", "buckets", "views",
    "links", "project_iam", "view_iam",
})
_SYSTEM_BUCKETS = {
    "_Required": (400, {"_AllLogs"}),
    "_Default": (30, {"_AllLogs", "_Default"}),
}


def _fail():
    raise ValueError("observer config review failed") from None


def _bounded_json(value):
    """Validate JSON-compatible input with small depth, node and byte limits."""
    nodes = 0

    def walk(item, depth):
        nonlocal nodes
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            _fail()
        if item is None or type(item) in (bool, int):
            return
        if type(item) is float:
            if not math.isfinite(item):
                _fail()
            return
        if isinstance(item, str):
            if len(item) > MAX_STRING_CHARS:
                _fail()
            return
        if isinstance(item, Mapping):
            if len(item) > MAX_LIST_ITEMS:
                _fail()
            for key, child in item.items():
                if not isinstance(key, str) or len(key) > MAX_STRING_CHARS:
                    _fail()
                walk(key, depth + 1)
                walk(child, depth + 1)
            return
        if isinstance(item, (list, tuple)):
            if len(item) > MAX_LIST_ITEMS:
                _fail()
            for child in item:
                walk(child, depth + 1)
            return
        _fail()

    walk(value, 0)
    try:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                             allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        _fail()
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        _fail()
    return encoded


def _items(response, field):
    if not isinstance(response, Mapping) or set(response) - {field, "nextPageToken"}:
        _fail()
    if "nextPageToken" in response:
        token = response["nextPageToken"]
        if not isinstance(token, str) or token != "":
            _fail()
    if field == "links" and field not in response:
        items = []
    else:
        items = response.get(field)
    if not isinstance(items, list) or len(items) > MAX_LIST_ITEMS:
        _fail()
    return items


def _policy(policy, *, allow_empty=False):
    if (not isinstance(policy, Mapping)
            or set(policy) - {"version", "bindings", "etag", "auditConfigs"}):
        _fail()
    bindings = policy.get("bindings", [])
    if not isinstance(bindings, list) or len(bindings) > MAX_LIST_ITEMS:
        _fail()
    if not bindings and not allow_empty:
        _fail()
    public = 0
    for binding in bindings:
        if not isinstance(binding, Mapping) or set(binding) - {"role", "members", "condition"}:
            _fail()
        role = binding.get("role")
        members = binding.get("members")
        if not isinstance(role, str) or not role.strip():
            _fail()
        if (not isinstance(members, list) or not members
                or len(members) > MAX_LIST_ITEMS):
            _fail()
        if any(not isinstance(member, str) or not member.strip() for member in members):
            _fail()
        public += sum(member in _PUBLIC_MEMBERS for member in members)
    return len(bindings), public


def _sink_counts(response, project):
    sinks = _items(response, "sinks")
    if len(sinks) != 2:
        _fail()
    expected = {
        "_Required": f"logging.googleapis.com/projects/{project}/locations/global/buckets/_Required",
        "_Default": f"logging.googleapis.com/projects/{project}/locations/global/buckets/_Default",
    }
    seen = set()
    for sink in sinks:
        if not isinstance(sink, Mapping):
            _fail()
        name = sink.get("name")
        if name not in expected or name in seen:
            _fail()
        seen.add(name)
        if (sink.get("destination") != expected[name]
                or ("resourceName" in sink
                    and sink["resourceName"] != f"projects/{project}/sinks/{name}")
                or sink.get("exclusions", []) != []
                or sink.get("disabled", False) is not False
                or sink.get("includeChildren", False) is not False
                or sink.get("interceptChildren", False) is not False):
            _fail()
        if any(key not in {
                "name", "destination", "exclusions", "disabled", "includeChildren",
                "interceptChildren", "filter", "description", "writerIdentity",
                "resourceName", "createTime", "updateTime", "bigqueryOptions", "gcsOptions",
                "pubsubOptions", "analyticsOptions", "uniqueWriterIdentity",
        } for key in sink):
            _fail()
    if seen != set(expected):
        _fail()
    return len(sinks)


def _bucket_and_view_counts(snapshot, project):
    buckets = _items(snapshot["buckets"], "buckets")
    if len(buckets) != 2:
        _fail()
    names = {}
    for bucket in buckets:
        if not isinstance(bucket, Mapping):
            _fail()
        name = bucket.get("name")
        prefix = f"projects/{project}/locations/"
        if not isinstance(name, str) or not name.startswith(prefix):
            _fail()
        location, separator, bucket_id = name[len(prefix):].partition("/buckets/")
        if not separator or "/" in bucket_id or location != "global":
            _fail()
        if bucket_id not in _SYSTEM_BUCKETS or bucket_id in names:
            _fail()
        expected_name = f"projects/{project}/locations/global/buckets/{bucket_id}"
        retention, _ = _SYSTEM_BUCKETS[bucket_id]
        retention_days = bucket.get("retentionDays")
        if (name != expected_name or bucket.get("lifecycleState") != "ACTIVE"
                or type(retention_days) is not int or retention_days != retention):
            _fail()
        names[bucket_id] = expected_name
    if set(names) != set(_SYSTEM_BUCKETS):
        _fail()

    if set(snapshot["views"]) != set(names):
        _fail()
    full_view_names = set()
    count = 0
    for bucket_id, bucket_name in names.items():
        views = _items(snapshot["views"][bucket_id], "views")
        expected_ids = _SYSTEM_BUCKETS[bucket_id][1]
        ids = set()
        for view in views:
            if not isinstance(view, Mapping):
                _fail()
            name = view.get("name")
            prefix = bucket_name + "/views/"
            if not isinstance(name, str) or not name.startswith(prefix):
                _fail()
            view_id = name[len(prefix):]
            if not view_id or "/" in view_id or view_id in ids:
                _fail()
            ids.add(view_id)
            full_view_names.add(name)
        if ids != expected_ids:
            _fail()
        count += len(views)
    if set(snapshot["view_iam"]) != full_view_names:
        _fail()
    return len(buckets), count, full_view_names


def _link_count(snapshot):
    if set(snapshot["links"]) != set(_SYSTEM_BUCKETS):
        _fail()
    total = 0
    for bucket_id in _SYSTEM_BUCKETS:
        links = _items(snapshot["links"][bucket_id], "links")
        if links:
            _fail()
        total += len(links)
    return total


def _normalize(value):
    if isinstance(value, Mapping):
        return {key: _normalize(item) for key, item in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        normalized = [_normalize(item) for item in value]
        return sorted(normalized, key=lambda item: json.dumps(
            item, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
        ))
    return value


def _snapshot(snapshot, project, instance):
    if not isinstance(snapshot, Mapping) or set(snapshot) != _SNAPSHOT_KEYS:
        _fail()
    if (snapshot.get("project") != project or snapshot.get("instance") != instance
            or type(snapshot.get("parent_present")) is not bool):
        _fail()
    sink_count = _sink_counts(snapshot["sinks"], project)
    bucket_count, view_count, view_names = _bucket_and_view_counts(snapshot, project)
    link_count = _link_count(snapshot)
    project_bindings, project_public = _policy(snapshot["project_iam"])
    view_bindings = public = 0
    if set(snapshot["view_iam"]) != view_names:
        _fail()
    for policy in snapshot["view_iam"].values():
        bindings, public_count = _policy(policy, allow_empty=True)
        view_bindings += bindings
        public += public_count
    public += project_public
    return {
        "sinks": sink_count,
        "buckets": bucket_count,
        "views": view_count,
        "links": link_count,
        "iam_bindings": project_bindings + view_bindings,
        "public_grants": public,
        "parent_scope_unassessed": snapshot["parent_present"],
        "canonical": json.dumps(_normalize(snapshot), ensure_ascii=False, sort_keys=True,
                                 separators=(",", ":"), allow_nan=False),
    }


def review_routing(*, before, after, project, instance):
    """Review two bounded project routing snapshots; return counts and flags only.

    ``sinks`` must come from ``projects.sinks.list`` with ``in_scope=ALL``;
    ``buckets`` from ``locations/-``. The collector must fully paginate and
    combine each list before calling this reviewer. Since the API exposes only
    intercepting ancestor sinks from ``in_scope=ALL``, parent scope is marked
    unassessed whenever either snapshot reports an existing parent. IAM is checked
    only for public grants and change; no principal is approved here.
    """
    try:
        if (not isinstance(project, str) or not _PROJECT.fullmatch(project)
                or not isinstance(instance, str) or not _INSTANCE.fullmatch(instance)):
            _fail()
        _bounded_json(before)
        _bounded_json(after)
        before_summary = _snapshot(before, project, instance)
        after_summary = _snapshot(after, project, instance)
        if before_summary["canonical"] != after_summary["canonical"]:
            _fail()
        if before_summary["public_grants"]:
            _fail()
        return {
            "sinks": before_summary["sinks"],
            "buckets": before_summary["buckets"],
            "views": before_summary["views"],
            "links": before_summary["links"],
            "iam_bindings": before_summary["iam_bindings"],
            "public_grants": 0,
            "routing_unchanged": True,
            "iam_unchanged": True,
            "parent_scope_unassessed": before_summary["parent_scope_unassessed"],
        }
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        raise ValueError("observer config review failed") from None
