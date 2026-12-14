"""Consumer of a buyer's no-order rehearsal for the synthetic H100 Typo trial.

The buyer retains the three-session digest independently of the cloud operator.
The operator supplies serial, retained-window and cleanup observations. These
are local vetoes, never authority to release customer data or evidence that all
platform flows are accounted for. Only a fresh live appraisal can authorize a
session. The buyer connects to the test worker for three public probes and
reads Base Sepolia through the fixed RPC. This module opens no wallet or channel.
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
import private_unfunded_chain
from private_instance_pin import validate_expected_instance
from private_log_window import _timestamp
from private_synthetic_gate import require_retained_controls, require_serial_control
from qwen_link import encode


_SCHEMA = "timp.private.clearance.v2"
_CHECKPOINT_LOCAL_SCHEMA = "timp.private.unfunded.checkpoint-local.v1"
_CHAIN_LOCAL_SCHEMA = "timp.private.unfunded.chain-local.v1"
_LIMIT = 131_072
_MAX_AGE = 24 * 3600
_SETTLING = 360
_MAX_CHAIN_FUTURE_SKEW = 30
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


def _chain_result(value, baseline):
    """Validate the public chain proof and reject a timestamp from the future."""
    result = private_unfunded_chain.validate_refusal(value, baseline)
    now = _now()
    _need(result["after"]["timestamp"] <= now + _MAX_CHAIN_FUTURE_SKEW)
    return result


def _validate(record, plan):
    from private_baseline import validate_baseline

    _keys(record, {"schema", "baseline", "buyer_sha256", "chain_result",
                   "serial", "retained", "cleanup"})
    _need(record["schema"] == _SCHEMA)
    pin = record["buyer_sha256"]
    _need(type(pin) is str and pin == _digest(encode(record["baseline"])))
    baseline = validate_baseline(record["baseline"])
    canonical_chain = _chain_result(record["chain_result"], baseline)
    _need(encode(canonical_chain) == encode(record["chain_result"]))
    instance = validate_expected_instance(baseline["instance"])
    name, numeric = instance.split(":")
    _need(name == plan["controls"]["h100"]["name"])
    runtime = plan["expected_runtime"]
    start, last_serial = _capture(record["serial"], "serial", numeric, runtime, pin)
    retained_start, end = _capture(record["retained"], "retained", numeric, runtime, pin)
    _need(canonical_chain["before"]["timestamp"] <= start
          and canonical_chain["after"]["timestamp"] <= end)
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


def build_clearance(*, baseline, buyer_sha256, chain_result, serial, retained, cleanup) -> bytes:
    """Combine a locally pinned buyer result and matching operator observations."""
    try:
        record = dict(schema=_SCHEMA, baseline=baseline, buyer_sha256=buyer_sha256,
                      chain_result=chain_result,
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


def _h100_name():
    name = private_release.release_plan()["controls"]["h100"]["name"]
    _need(type(name) is str and name.isascii() and bool(name))
    return name


def gpu_review_name() -> str:
    return "gpu-review-" + _digest(_h100_name().encode("ascii")) + ".json"


def _checkpoint_name():
    return "unfunded-before-" + _digest(_h100_name().encode("ascii")) + ".json"


def _chain_result_name():
    return "unfunded-result-" + _digest(_h100_name().encode("ascii")) + ".json"


def _read_private_bytes(buyer_root: Path, name: str) -> bytes:
    directory = _private_directory(buyer_root)
    try:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        fd = os.open(name, flags, dir_fd=directory)
        try:
            info = os.fstat(fd)
            _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                  and info.st_uid == os.getuid() and not info.st_mode & 0o077
                  and 0 < info.st_size <= _LIMIT)
            with os.fdopen(fd, "rb", closefd=False) as source:
                raw = source.read(_LIMIT + 1)
            _need(len(raw) == info.st_size)
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def _write_private_exclusive(buyer_root: Path, name: str, raw: bytes) -> None:
    directory = _private_directory(buyer_root)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(name, flags, 0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as target:
            _need(target.write(raw) == len(raw))
            target.flush()
            os.fsync(target.fileno())
        os.fsync(directory)
    finally:
        os.close(directory)


def _read_canonical_object(raw: bytes) -> dict:
    value = json.loads(raw, object_pairs_hook=private_restart._no_duplicate_fields)
    _need(type(value) is dict and encode(value) == raw)
    return value


def _read_checkpoint(buyer_root: Path) -> dict:
    wrapper = _read_canonical_object(_read_private_bytes(buyer_root, _checkpoint_name()))
    _keys(wrapper, {"schema", "instance_name", "checkpoint"})
    _need(wrapper["schema"] == _CHECKPOINT_LOCAL_SCHEMA
          and wrapper["instance_name"] == _h100_name())
    checkpoint = private_unfunded_chain.validate_checkpoint(wrapper["checkpoint"])
    return checkpoint


def _read_buyer_baseline(buyer_root: Path, expected_instance: str) -> dict:
    from private_baseline import validate_baseline

    baseline = validate_baseline(_read_canonical_object(
        _read_private_bytes(buyer_root, _local_name())))
    _need(baseline["instance"] == expected_instance)
    return baseline


def begin_unfunded_chain(buyer_root: Path) -> dict:
    """Pin the pre-boot block before renting the named synthetic H100 VM."""
    try:
        # Refuse to create a checkpoint after a baseline or result already exists.
        directory = _private_directory(buyer_root)
        try:
            for name in (_local_name(), _checkpoint_name(), _chain_result_name()):
                try:
                    os.stat(name, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise ValueError
        finally:
            os.close(directory)
        checkpoint = private_unfunded_chain.validate_checkpoint(
            private_unfunded_chain.checkpoint())
        now = _now()
        _need(checkpoint["timestamp"] <= now + _MAX_CHAIN_FUTURE_SKEW
              and now - checkpoint["timestamp"] <= 2100)
        raw = encode({
            "schema": _CHECKPOINT_LOCAL_SCHEMA,
            "instance_name": _h100_name(),
            "checkpoint": checkpoint,
        })
        _need(0 < len(raw) <= _LIMIT)
        _write_private_exclusive(buyer_root, _checkpoint_name(), raw)
        return checkpoint
    except Exception:
        raise ValueError(_ERROR) from None


def finish_unfunded_chain(buyer_root: Path, expected_instance: str) -> dict:
    """Verify and pin the no-order channel after the baseline sessions finish."""
    try:
        expected_instance = validate_expected_instance(expected_instance)
        _need(expected_instance is not None
              and expected_instance.split(":", 1)[0] == _h100_name())
        directory = _private_directory(buyer_root)
        try:
            try:
                os.stat(_chain_result_name(), dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError
        finally:
            os.close(directory)
        checkpoint = _read_checkpoint(buyer_root)
        baseline = _read_buyer_baseline(buyer_root, expected_instance)
        verified = private_unfunded_chain.verify_refusal(checkpoint, baseline)
        result = _chain_result(verified, baseline)
        _need(encode(result) == encode(verified)
              and encode(result["before"]) == encode(checkpoint))
        wrapper = {
            "schema": _CHAIN_LOCAL_SCHEMA,
            "instance": expected_instance,
            "baseline_sha256": _digest(encode(baseline)),
            "result": result,
        }
        raw = encode(wrapper)
        _need(0 < len(raw) <= _LIMIT)
        _write_private_exclusive(buyer_root, _chain_result_name(), raw)
        return result
    except Exception:
        raise ValueError(_ERROR) from None


def load_chain_result(buyer_root: Path, expected_instance: str, baseline: dict) -> dict:
    """Read the exact owner-only result before preparing a clearance record."""
    try:
        expected_instance = validate_expected_instance(expected_instance)
        _need(expected_instance is not None
              and expected_instance.split(":", 1)[0] == _h100_name())
        buyer_baseline = _read_buyer_baseline(buyer_root, expected_instance)
        _need(encode(buyer_baseline) == encode(baseline))
        wrapper = _read_canonical_object(
            _read_private_bytes(buyer_root, _chain_result_name()))
        _keys(wrapper, {"schema", "instance", "baseline_sha256", "result"})
        _need(wrapper["schema"] == _CHAIN_LOCAL_SCHEMA
              and wrapper["instance"] == expected_instance
              and wrapper["baseline_sha256"] == _digest(encode(baseline)))
        checkpoint = _read_checkpoint(buyer_root)
        result = _chain_result(wrapper["result"], baseline)
        _need(encode(result) == encode(wrapper["result"])
              and encode(result["before"]) == encode(checkpoint))
        return result
    except Exception:
        raise ValueError(_ERROR) from None


def collect_for_buyer(buyer_root: Path, expected_instance: str, *, record_gpu: bool = False) -> dict:
    """Anchor the buyer's own live probes before accepting any operator file."""
    from private_baseline import collect_baseline, validate_baseline

    try:
        expected_instance = validate_expected_instance(expected_instance)
        _need(expected_instance is not None
              and expected_instance.split(":", 1)[0] == _h100_name())
        checkpoint = _read_checkpoint(buyer_root)
        now = _now()
        _need(checkpoint["timestamp"] <= now + _MAX_CHAIN_FUTURE_SKEW
              and now - checkpoint["timestamp"] <= 2100)
        directory = _private_directory(buyer_root)
        try:
            name = _local_name()
            try:
                os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError(_ERROR)
            _need(type(record_gpu) is bool)
            kwargs = {"review_path": buyer_root / gpu_review_name()} if record_gpu else {}
            captured = validate_baseline(collect_baseline(expected_instance, **kwargs))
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
    raw = _read_private_bytes(buyer_root, _local_name())
    _need(raw == encode(baseline))


def _check_buyer_chain_copy(buyer_root: Path, baseline, chain_result):
    saved = load_chain_result(buyer_root, baseline["instance"], baseline)
    _need(encode(saved) == encode(chain_result))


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
        _check_buyer_chain_copy(buyer_root, baseline, record["chain_result"])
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
