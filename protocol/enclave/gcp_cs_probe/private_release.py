"""Local approval for new private Qwen sessions. Never use a peer's release list.

The buyer reviews the source release and this pin together. Updating either
requires a new approval. Historical recovery uses the original sealed evidence.
"""
from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
from pathlib import Path

import private_attestation
from qwen_link import encode


PLAN_PATH = Path(__file__).with_name("private-plan-44.json")
_PLAN_SHA256 = "fcc6811526c31bca25e9025a794417451621a031f40bb3752b77e97d8d8c60c3"
_APPROVED_GUEST_OS_VERSION = "261200"


def release_plan() -> dict:
    """Authenticate the exact local release record on every live check."""
    try:
        data = PLAN_PATH.read_bytes()
    except OSError as exc:
        raise ValueError("buyer release record unavailable") from exc
    if hashlib.sha256(data).hexdigest() != _PLAN_SHA256:
        raise ValueError("buyer release record changed")
    return json.loads(data)


def _digest(value: dict) -> str:
    return "sha256:" + hashlib.sha256(encode(value)).hexdigest()


def require_release(runtime: str, model: str, profile: dict) -> None:
    """Match one complete, pre-approved profile and its privacy policy."""
    plan = release_plan()
    if type(runtime) is not str or runtime != plan["expected_runtime"]:
        raise ValueError("runtime outside the approved buyer release")
    if type(model) is not str or model != plan["model_manifest"]:
        raise ValueError("model outside the approved buyer release")
    profile_id = _digest(profile)
    policy_id = _digest({
        "profile": profile,
        "isolation": private_attestation.ISOLATION,
        "privacy": private_attestation.PRIVACY,
    })
    if not any(entry["profile_sha256"] == profile_id
               and entry["static_policy_sha256"] == policy_id
               for entry in plan["profiles"].values()):
        raise ValueError("settings outside the approved buyer release")


def require_guest_os_version(claims: Mapping[str, object]) -> None:
    """Require the exact buyer-approved Google Confidential Space OS claim."""
    if (not isinstance(claims, Mapping)
            or type(claims.get("swversion")) is not list
            or claims["swversion"] != [_APPROVED_GUEST_OS_VERSION]):
        raise ValueError("guest OS version outside the approved buyer release")
