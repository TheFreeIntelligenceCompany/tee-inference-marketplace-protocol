"""Consumer of a buyer's no-order rehearsal for the synthetic H100 Typo trial.

The buyer retains the three-session digest independently of the cloud operator.
The operator supplies serial, retained-window and cleanup observations. These
are local vetoes, never authority to release customer data or evidence that all
platform flows are accounted for. Only a fresh live appraisal can authorize a
session. This module does not open a wallet, network connection or channel.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

import private_client
import private_release
import private_restart
from private_instance_pin import validate_expected_instance
from private_log_window import _timestamp
from private_synthetic_gate import require_retained_controls, require_serial_control
from qwen_link import encode


_SCHEMA = "timp.private.clearance.v1"
_LIMIT = 131_072
_MAX_AGE = 24 * 3600
_SETTLING = 360
_ERROR = "synthetic baseline refused"
_HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_CONTROLS = ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]
_ABSENT = {"instances", "disks", "addresses", "project_grants", "repository_grants"}


def _now():
    return int(time.time())


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _need(ok):
    if ok is not True:
        raise ValueError(_ERROR)


def _keys(value, fields):
    _need(type(value) is dict and set(value) == fields)


def _second(stamp):
    _need(type(stamp) is str and len(stamp) == 20 and stamp.endswith("Z"))
    return _timestamp(stamp) // 1_000_000_000


def _capture(item, mode, instance_id, runtime, pin):
    _keys(item, {"mode", "stage", "start", "end", "instance", "runtime",
                 "baseline_sha256", "calibration", "synthetic_scope_checked",
                 "strict_observation", "reports"})
    _need(item["instance"] == instance_id and item["runtime"] == runtime
          and item["baseline_sha256"] == pin and item["stage"] == "no-order"
          and item["mode"] == mode and item["calibration"] == {}
          and item["synthetic_scope_checked"] is True)
    reports = item["reports"]
    if mode == "serial":
        require_serial_control(reports)
    else:
        require_retained_controls(reports)
    # A fixed diagnostic exception can be eligible for synthetic collection
    # while the full-boot observation still has missing coverage. Preserve it.
    _need(item["strict_observation"] is all(row["observed"] is True for row in reports.values()))
    return _second(item["start"]), _second(item["end"])


def _validate(record, plan):
    from private_baseline import validate_baseline

    _keys(record, {"schema", "baseline", "buyer_sha256", "serial", "retained", "cleanup"})
    _need(record["schema"] == _SCHEMA)
    pin = record["buyer_sha256"]
    _need(type(pin) is str and pin == _digest(encode(record["baseline"])))
    baseline = validate_baseline(record["baseline"])
    instance = validate_expected_instance(baseline["instance"])
    name, numeric = instance.split(":")
    _need(name == plan["controls"]["h100"]["name"])
    runtime = plan["expected_runtime"]
    start, last_serial = _capture(record["serial"], "serial", numeric, runtime, pin)
    retained_start, end = _capture(record["retained"], "retained", numeric, runtime, pin)
    cleanup = record["cleanup"]
    _keys(cleanup, _ABSENT | {"instance", "runtime", "baseline_sha256", "observed"})
    _need(cleanup["instance"] == instance and cleanup["runtime"] == runtime
          and cleanup["baseline_sha256"] == pin)
    _need(all(type(cleanup[k]) is int and cleanup[k] == 0 for k in _ABSENT))
    cleared = _second(cleanup["observed"])
    now = _now()
    _need(start == retained_start and 0 < start <= baseline["started"]
          <= baseline["finished"] <= last_serial <= cleared
          and cleared + _SETTLING <= end <= now <= start + _MAX_AGE)
    return baseline


def build_clearance(*, baseline, buyer_sha256, serial, retained, cleanup) -> bytes:
    """Combine a locally pinned buyer result and matching operator observations."""
    try:
        record = dict(schema=_SCHEMA, baseline=baseline, buyer_sha256=buyer_sha256,
                      serial=serial, retained=retained, cleanup=cleanup)
        raw = encode(record)
        _need(len(raw) <= _LIMIT)
        _validate(record, private_release.release_plan())
        return raw
    except Exception:
        raise ValueError(_ERROR) from None


def _for_replacement(record, expected_instance, runtime):
    plan = private_release.release_plan()
    _need(type(runtime) is str and runtime == plan["expected_runtime"])
    name, numeric = validate_expected_instance(expected_instance).split(":")
    _need(name == plan["controls"]["purchase"]["name"])
    baseline = _validate(record, plan)
    _need(numeric != baseline["instance"].split(":")[1])
    return baseline


def _private_directory(root):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        _need(info.st_uid == os.getuid() and not info.st_mode & 0o077)
        return fd
    except Exception:
        os.close(fd)
        raise


def _local_name():
    # The name is independent of caller-provided data. Separate baseline VMs
    # on the same measured image must never overwrite a previous observation.
    name = private_release.release_plan()["controls"]["h100"]["name"]
    return "baseline-" + _digest(name.encode("ascii")) + ".json"


def collect_for_buyer(buyer_root: Path, expected_instance: str) -> dict:
    """Anchor the buyer's own live probes before accepting any operator file."""
    from private_baseline import collect_baseline, validate_baseline

    try:
        directory = _private_directory(buyer_root)
        try:
            name = _local_name()
            try:
                os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError(_ERROR)
            captured = validate_baseline(collect_baseline(expected_instance))
            _need(captured["instance"] == expected_instance)
            raw = encode(captured)
            _need(0 < len(raw) <= _LIMIT)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            fd = os.open(name, flags, 0o600, dir_fd=directory)
            with os.fdopen(fd, "wb") as target:
                _need(target.write(raw) == len(raw))
                target.flush()
                os.fsync(target.fileno())
            os.fsync(directory)
            return captured
        finally:
            os.close(directory)
    except Exception:
        raise ValueError(_ERROR) from None


def _check_buyer_copy(buyer_root: Path, baseline):
    directory = _private_directory(buyer_root)
    try:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        fd = os.open(_local_name(), flags, dir_fd=directory)
        try:
            info = os.fstat(fd)
            _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                  and info.st_uid == os.getuid() and not info.st_mode & 0o077
                  and 0 < info.st_size <= _LIMIT)
            with os.fdopen(fd, "rb", closefd=False) as source:
                raw = source.read(_LIMIT + 1)
            _need(len(raw) == info.st_size and raw == encode(baseline))
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def load_clearance(path: Path, sha256: str, expected_instance: str, runtime: str, *,
                   buyer_root: Path) -> dict:
    """Read exactly the precommitted buyer file. Never accept a seller's pin."""
    try:
        _need(type(sha256) is str and _HEX.fullmatch(sha256) is not None)
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            _need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= _LIMIT)
            with os.fdopen(fd, "rb", closefd=False) as source:
                raw = source.read(_LIMIT + 1)
        finally:
            os.close(fd)
        _need(len(raw) == info.st_size and _digest(raw) == sha256)
        record = json.loads(raw, object_pairs_hook=private_restart._no_duplicate_fields)
        _need(encode(record) == raw)
        baseline = _for_replacement(record, expected_instance, runtime)
        _check_buyer_copy(buyer_root, baseline)
        return record
    except Exception:
        raise ValueError(_ERROR) from None


def require_replacement(clearance, peer, approved, expected_instance, runtime, *,
                        revoked=(), expected_ueid=None) -> str:
    """Require the actual paid peer to differ from every old session."""
    from private_baseline import verify_replacement

    try:
        baseline = _for_replacement(clearance, expected_instance, runtime)
        execution, auth = approved
        _need(auth["rejected"] == _CONTROLS)
        private_client._check_live_approval(
            peer, execution, auth, revoked, expected_ueid=expected_ueid,
            expected_instance=expected_instance,
        )
        current = private_restart.summarize_observation(peer, execution, auth, expected_instance)
        verify_replacement(baseline, current, expected_instance)
        return _digest(encode(current))
    except Exception:
        raise ValueError("synthetic replacement refused") from None
