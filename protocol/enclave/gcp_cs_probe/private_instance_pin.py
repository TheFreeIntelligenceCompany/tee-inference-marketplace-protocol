"""Buyer-only validation for an optional signed Google Compute instance pin."""
from collections.abc import Mapping
import re


_INSTANCE_NAME = re.compile(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_INSTANCE_ID = re.compile(r"[1-9][0-9]{0,19}", re.ASCII)
_MAX_INSTANCE_ID = (1 << 64) - 1


def _parse_name_and_id(name, instance_id):
    if (type(name) is not str or _INSTANCE_NAME.fullmatch(name) is None
            or type(instance_id) is not str or _INSTANCE_ID.fullmatch(instance_id) is None):
        raise ValueError("invalid GCE instance pin")
    if int(instance_id) > _MAX_INSTANCE_ID:
        raise ValueError("invalid GCE instance pin")
    return name, instance_id


def validate_expected_instance(value):
    """Validate canonical buyer input without coercion or echoing the value."""
    if value is None:
        return None
    if type(value) is not str or value.count(":") != 1:
        raise ValueError("invalid expected GCE instance pin")
    name, instance_id = value.split(":", 1)
    try:
        _parse_name_and_id(name, instance_id)
    except ValueError:
        raise ValueError("invalid expected GCE instance pin") from None
    return value


def require_signed_instance(claims, expected_instance):
    """Require authenticated `submods.gce` name and ID to match buyer policy."""
    expected_instance = validate_expected_instance(expected_instance)
    if expected_instance is None:
        return False
    try:
        submods = claims.get("submods") if isinstance(claims, Mapping) else None
        gce = submods.get("gce") if isinstance(submods, Mapping) else None
        if not isinstance(gce, Mapping):
            raise ValueError
        actual = _parse_name_and_id(gce.get("instance_name"), gce.get("instance_id"))
    except (AttributeError, TypeError, ValueError):
        raise ValueError("signed instance pin does not match buyer policy") from None
    expected = tuple(expected_instance.split(":", 1))
    if actual != expected:
        raise ValueError("signed instance pin does not match buyer policy")
    return True
