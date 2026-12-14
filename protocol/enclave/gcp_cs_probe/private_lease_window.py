"""Fail-closed temporal checks for a short-lived GCP spot VM lease."""

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import re


_RFC3339 = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T"
    r"([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?"
    r"(Z|[+-][0-9]{2}:[0-9]{2})$"
)
_EXPIRY = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _reject():
    raise ValueError("lease window rejected")


def _instant(value):
    if not isinstance(value, str):
        _reject()
    match = _RFC3339.fullmatch(value)
    if match is None:
        _reject()
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    fraction, zone = match.group(7), match.group(8)
    if zone == "Z":
        tz = timezone.utc
    else:
        offset_hours = int(zone[1:3])
        offset_minutes = int(zone[4:6])
        if offset_hours > 23 or offset_minutes > 59:
            _reject()
        offset = timedelta(hours=offset_hours, minutes=offset_minutes)
        if zone[0] == "-":
            offset = -offset
        tz = timezone(offset)
    try:
        whole = datetime(year, month, day, hour, minute, second, tzinfo=tz).astimezone(timezone.utc)
    except (OverflowError, ValueError):
        _reject()
    delta = whole - _EPOCH
    seconds = Decimal(delta.days * 86400 + delta.seconds)
    if fraction:
        seconds += Decimal("0." + fraction)
    return seconds


def _now_instant(value):
    if not isinstance(value, datetime) or value.tzinfo is None:
        _reject()
    try:
        offset = value.utcoffset()
        if offset is None:
            _reject()
        utc = value.astimezone(timezone.utc)
        delta = utc - _EPOCH
    except (OverflowError, TypeError, ValueError):
        _reject()
    return Decimal(delta.days * 86400 + delta.seconds) + Decimal(utc.microsecond) / Decimal(1000000)


def _field(mapping, key):
    if not isinstance(mapping, Mapping) or key not in mapping:
        _reject()
    return mapping[key]


def require_lease_window(vm, expires, *, now=None):
    """Validate VM lifecycle and IAM expiry bounds without reading external state.

    Any malformed or out-of-policy input raises the same ValueError so callers
    do not accidentally expose instance metadata in diagnostics.
    """
    try:
        if not isinstance(vm, Mapping):
            _reject()
        if _field(vm, "status") != "RUNNING":
            _reject()
        scheduling = _field(vm, "scheduling")
        if _field(scheduling, "provisioningModel") != "SPOT":
            _reject()
        if _field(scheduling, "instanceTerminationAction") != "DELETE":
            _reject()

        created = _instant(_field(vm, "creationTimestamp"))
        termination = _instant(_field(scheduling, "terminationTime"))
        if "resourceStatus" in vm:
            resource_status = vm["resourceStatus"]
            if not isinstance(resource_status, Mapping):
                _reject()
            if "scheduling" in resource_status:
                resource_scheduling = resource_status["scheduling"]
                if not isinstance(resource_scheduling, Mapping):
                    _reject()
                if "terminationTimestamp" in resource_scheduling:
                    resource_termination = _instant(resource_scheduling["terminationTimestamp"])
                    if resource_termination != termination:
                        _reject()

        if not isinstance(expires, str) or _EXPIRY.fullmatch(expires) is None:
            _reject()
        expiry = _instant(expires)
        current = _now_instant(now if now is not None else datetime.now(timezone.utc))

        if not (created <= current < termination <= created + Decimal(35 * 60)):
            _reject()
        if not (termination + Decimal(90) < expiry):
            _reject()
        upper_bound = min(
            created + Decimal(40 * 60),
            termination + Decimal(5 * 60),
            current + Decimal(40 * 60),
        )
        if expiry > upper_bound:
            _reject()
    except Exception:
        raise ValueError("lease window rejected") from None
    return None
