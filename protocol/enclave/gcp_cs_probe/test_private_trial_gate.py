"""Buyer-held evidence is a veto for the synthetic test, never hardware proof."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
import sys
from types import SimpleNamespace

import pytest

import private_release
from qwen_link import encode
from test_private_synthetic_gate import _retained, _serial_report


_START = 1_800_000_000
_PLAN = private_release.release_plan()
_OLD = _PLAN["controls"]["h100"]["name"] + ":2345678912345678901"
_NEW = _PLAN["controls"]["purchase"]["name"] + ":3456789123456789012"
_RUNTIME = _PLAN["expected_runtime"]


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _case():
    baseline = {"instance": _OLD, "started": _START + 900, "finished": _START + 1050,
                "test_only": "synthetic baseline"}
    pin = _digest(encode(baseline))
    base = {"runtime": _RUNTIME, "instance": _OLD.split(":")[1], "stage": "no-order",
            "start": _utc(_START), "baseline_sha256": pin, "calibration": {},
            "synthetic_scope_checked": True}
    def capture(mode, end, report):
        return dict(base, mode=mode, end=_utc(end), reports=report,
                    strict_observation=all(r["observed"] is True for r in report.values()))
    return dict(
        baseline=baseline, buyer_sha256=pin,
        chain_result=_chain_result(baseline),
        serial=capture("serial", _START + 1090, _serial_report()),
        retained=capture("retained", _START + 1550, _retained()),
        cleanup={"instance": _OLD, "baseline_sha256": pin, "runtime": _RUNTIME,
                 "observed": _utc(_START + 1150), "instances": 0, "disks": 0,
                 "addresses": 0, "project_grants": 0, "repository_grants": 0},
    )


def _checkpoint(block, timestamp):
    return {"schema": "timp.private.unfunded.chain-checkpoint.v1",
            "chain_id": 84532, "block": block,
            "block_hash": "0x" + f"{block:064x}", "timestamp": timestamp}


def _chain_result(baseline):
    return {
        "schema": "timp.private.unfunded.chain-refusal.v1",
        "chain_id": 84532,
        "before": _checkpoint(100, _START - 1),
        "after": _checkpoint(120, baseline["finished"] + 1),
        "channel": "ab" * 32,
        "proof_digest": "cd" * 32,
        "baseline_sha256": _digest(encode(baseline)),
    }


@pytest.fixture
def subject(monkeypatch):
    # This test isolates record transport, cleanup and observation checks. The
    # companion baseline tests exercise the three proofs and reuse checks.
    def validated(prior):
        if prior != _case()["baseline"]:
            raise ValueError("unexpected proof data")
        return deepcopy(prior)

    def replacement(prior, current, pin):
        validated(prior)
        if current != {"test": "current"} or pin != _NEW:
            raise ValueError("unexpected live peer")

    monkeypatch.setitem(sys.modules, "private_baseline", SimpleNamespace(
        validate_baseline=validated, verify_replacement=replacement))
    import private_trial_gate as gate
    monkeypatch.setattr(gate, "_now", lambda: _START + 1600)
    monkeypatch.setattr(gate.private_unfunded_chain, "checkpoint",
                        lambda: _checkpoint(100, _START - 1))
    monkeypatch.setattr(gate.private_unfunded_chain, "verify_refusal",
                        lambda checkpoint, baseline: _chain_result(baseline))

    def validate_refusal(result, baseline):
        expected = _chain_result(baseline)
        if result != expected:
            raise ValueError("invalid synthetic chain result")
        return deepcopy(result)

    monkeypatch.setattr(gate.private_unfunded_chain, "validate_refusal", validate_refusal)
    return gate


def _read(subject, tmp_path, raw, expected=_NEW, runtime=_RUNTIME, pin=None):
    own = tmp_path / "trusted"
    if not own.exists():
        own.mkdir(mode=0o700)
        module = sys.modules["private_baseline"]
        module.collect_baseline = lambda _: _case()["baseline"]
        subject.begin_unfunded_chain(own)
        subject.collect_for_buyer(own, _OLD)
        subject.finish_unfunded_chain(own, _OLD)
    path = tmp_path / "local.json"
    path.write_bytes(raw)
    return subject.load_clearance(path, pin or _digest(raw), expected, runtime, buyer_root=own)


def test_local_only_record_rechecks_the_observer_inputs_and_session(subject, tmp_path, monkeypatch):
    case = _case()
    raw = subject.build_clearance(**case)
    assert isinstance(raw, bytes)
    current = _read(subject, tmp_path, raw)
    events = []
    def live(peer, execution, auth, revoked, expected_ueid, expected_instance):
        events.append((peer, execution, auth, revoked, expected_ueid, expected_instance))
    monkeypatch.setattr(subject.private_client, "_check_live_approval", live)
    monkeypatch.setattr(subject.private_restart, "summarize_observation",
                        lambda *a: {"test": "current"})
    auth = {"rejected": ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]}
    observed = subject.require_replacement(current, "peer", ("exec", auth), _NEW, _RUNTIME,
                                           revoked=("x",), expected_ueid="gpu")
    assert observed == _digest(encode({"test": "current"}))
    assert events == [("peer", "exec", auth, ("x",), "gpu", _NEW)]
    auth["rejected"].pop()
    with pytest.raises(ValueError, match="^synthetic replacement refused$"):
        subject.require_replacement(current, "peer", ("exec", auth), _NEW, _RUNTIME)
    auth["rejected"].append("H11")
    monkeypatch.setattr(subject.private_restart, "summarize_observation",
                        lambda *a: {"test": "stale"})
    with pytest.raises(ValueError, match="^synthetic replacement refused$"):
        subject.require_replacement(current, "peer", ("exec", auth), _NEW, _RUNTIME)


def test_clearance_cannot_be_built_without_two_block_unfunded_chain_result(subject):
    case = _case()
    del case["chain_result"]
    with pytest.raises(TypeError):
        subject.build_clearance(**case)


def test_clearance_rejects_checkpoint_after_operator_preboot_start(subject, monkeypatch):
    case = _case()
    case["chain_result"]["before"]["timestamp"] = _START + 1
    monkeypatch.setattr(subject.private_unfunded_chain, "validate_refusal",
                        lambda result, _baseline: result)

    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        subject.build_clearance(**case)


def test_clearance_rejects_chain_after_retained_observation_ends(subject, monkeypatch):
    case = _case()
    case["chain_result"]["after"]["timestamp"] = _START + 1551
    monkeypatch.setattr(subject.private_unfunded_chain, "validate_refusal",
                        lambda result, _baseline: result)

    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        subject.build_clearance(**case)


def test_finish_requires_result_to_use_the_pinned_preboot_checkpoint(
        subject, tmp_path, monkeypatch):
    subject.begin_unfunded_chain(tmp_path)
    monkeypatch.setattr(sys.modules["private_baseline"], "collect_baseline",
                        lambda _instance: _case()["baseline"], raising=False)
    subject.collect_for_buyer(tmp_path, _OLD)
    result = _chain_result(_case()["baseline"])
    result["before"] = _checkpoint(99, _START + 899)
    monkeypatch.setattr(subject.private_unfunded_chain, "verify_refusal",
                        lambda _checkpoint, _baseline: result)

    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        subject.finish_unfunded_chain(tmp_path, _OLD)
    assert not (tmp_path / subject._chain_result_name()).exists()


def test_load_requires_saved_result_to_match_pinned_preboot_checkpoint(
        subject, tmp_path):
    case = _case()
    raw = subject.build_clearance(**case)
    operator_record = tmp_path / "operator.json"
    operator_record.write_bytes(raw)
    buyer = tmp_path / "buyer"
    buyer.mkdir(mode=0o700)
    subject.begin_unfunded_chain(buyer)
    module = sys.modules["private_baseline"]
    module.collect_baseline = lambda _instance: case["baseline"]
    subject.collect_for_buyer(buyer, _OLD)
    subject.finish_unfunded_chain(buyer, _OLD)

    checkpoint_path = buyer / subject._checkpoint_name()
    wrapper = json.loads(checkpoint_path.read_bytes())
    wrapper["checkpoint"] = _checkpoint(99, _START + 899)
    checkpoint_path.write_bytes(encode(wrapper))

    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        subject.load_clearance(operator_record, _digest(raw), _NEW, _RUNTIME,
                               buyer_root=buyer)


@pytest.mark.parametrize("path,value", [
    (("buyer_sha256",), "77" * 32),
    (("chain_result", "proof_digest"), "ef" * 32),
    (("chain_result", "channel"), "00" * 32),
    (("chain_result", "after", "block"), 100),
    (("baseline", "finished"), _START + 1100),
    (("serial", "end"), _utc(_START + 1000)),
    (("serial", "instance"), _NEW.split(":")[1]),
    (("serial", "runtime"), "sha256:" + "90" * 32),
    (("serial", "mode"), "retained"),
    (("serial", "stage"), "after"),
    (("serial", "baseline_sha256"), "73" * 32),
    (("serial", "synthetic_scope_checked"), 1),
    (("serial", "reports", "serial_control", "runtime_prefix_observed"), False),
    (("serial", "reports", "serial", "matches"), 1),
    (("retained", "end"), _utc(_START + 1499)),
    (("retained", "end"), _utc(_START + 1800)),
    (("retained", "start"), _utc(_START + 1)),
    (("retained", "mode"), "serial"),
    (("retained", "strict_observation"), True),
    (("retained", "calibration"), {"historical": True}),
    (("retained", "reports", "h100_scope", "probe_sessions"), True),
    (("retained", "reports", "timing", "positive_offending_points", "egress_packets", "before"), 1),
    (("retained", "reports", "logs", "marker_scan"), "match"),
    (("retained", "reports", "metrics", "matches"), 1),
    (("cleanup", "observed"), _utc(_START + 1020)),
    (("cleanup", "instance"), _NEW),
    (("cleanup", "baseline_sha256"), "13" * 32),
    (("cleanup", "instances"), 1),
    (("cleanup", "disks"), False),
    (("cleanup", "addresses"), -1),
    (("cleanup", "project_grants"), 1),
    (("cleanup", "repository_grants"), 1),
    (("cleanup", "unreviewed"), "unexpected detail"),
])
def test_incomplete_unbound_or_out_of_order_inputs_are_refused(subject, tmp_path, path, value):
    case = _case()
    target = case
    for key in path[:-1]:
        target = target[key]
    assert type(target.get(path[-1])) != type(value) or target.get(path[-1]) != value
    target[path[-1]] = value
    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        subject.build_clearance(**case)
    # The reader must reject an equally malformed envelope even when the
    # caller recalculated a matching digest for the exact modified bytes.
    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        _read(subject, tmp_path, encode({"schema": "timp.private.clearance.v1", **case}))


def test_refuse_wrong_pin_noncanonical_unreadable_or_late_input(subject, tmp_path, monkeypatch):
    raw = subject.build_clearance(**_case())
    for payload in (b"", b"{}", raw + b"\n", b'{"schema":"duplicate",' + raw[1:],
                    b" " * 131073, b'{"number":NaN}', b'{"bad":"secret"}'):
        with pytest.raises(ValueError, match="^synthetic baseline refused$"):
            _read(subject, tmp_path, payload)
    for overrides in ({"pin": "ab" * 32}, {"pin": "BAD"},
                      {"runtime": "sha256:" + "00" * 32}, {"expected": _OLD},
                      {"expected": _NEW.split(":")[0] + ":" + _OLD.split(":")[1]},
                      {"expected": "other-vm:1234"}):
        with pytest.raises(ValueError, match="^synthetic baseline refused$"):
            _read(subject, tmp_path, raw, **overrides)
    alias = tmp_path / "link"
    alias.symlink_to(tmp_path / "local.json")
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    for target in [tmp_path / "missing", alias, fifo, tmp_path]:
        with pytest.raises(ValueError, match="^synthetic baseline refused$"):
            subject.load_clearance(target, _digest(raw), _NEW, _RUNTIME, buyer_root=tmp_path / "trusted")
    monkeypatch.setattr(subject, "_now", lambda: _START + 100_000)
    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        _read(subject, tmp_path, raw)


def test_seller_report_cannot_supply_the_buyers_own_evidence(subject, tmp_path, monkeypatch):
    case = _case()
    raw = subject.build_clearance(**case)
    operator = tmp_path / "operator"
    operator.mkdir(mode=0o700)
    record = operator / "no-order.json"
    record.write_bytes(raw)
    own = tmp_path / "buyer"
    own.mkdir(mode=0o700)

    def read():
        return subject.load_clearance(record, _digest(raw), _NEW, _RUNTIME, buyer_root=own)

    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        read()
    subject.begin_unfunded_chain(own)
    seen = []
    def collect(pin):
        seen.append(pin)
        return case["baseline"]
    monkeypatch.setattr(sys.modules["private_baseline"], "collect_baseline", collect, raising=False)
    confirmed = subject.collect_for_buyer(own, _OLD)
    assert confirmed == case["baseline"]
    result = subject.finish_unfunded_chain(own, _OLD)
    assert result == case["chain_result"]
    assert subject.load_chain_result(own, _OLD, confirmed) == result
    assert seen == [_OLD]
    baseline_path = own / subject._local_name()
    assert baseline_path.read_bytes() == encode(case["baseline"])
    assert (baseline_path.stat().st_mode & 0o777) == 0o600
    assert read()["baseline"] == confirmed
    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        subject.collect_for_buyer(own, _OLD)
    assert seen == [_OLD]  # refuse a second run before any fresh connection
    baseline_path.chmod(0o644)
    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        read()
    baseline_path.chmod(0o600)
    link = tmp_path / "copy"
    os.link(baseline_path, link)
    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        read()
    link.unlink()
    baseline_path.write_bytes(b"{}")
    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        read()
    baseline_path.unlink()
    baseline_path.symlink_to(record)
    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        read()


def test_failed_or_different_boot_is_never_saved(subject, tmp_path, monkeypatch):
    subject.begin_unfunded_chain(tmp_path)
    calls = []
    def collect(pin):
        calls.append(pin)
        return _case()["baseline"]

    monkeypatch.setattr(sys.modules["private_baseline"], "collect_baseline", collect, raising=False)
    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        subject.collect_for_buyer(tmp_path, _OLD[:-1] + "2")
    assert calls == [_OLD[:-1] + "2"]
    assert sorted(path.name for path in tmp_path.iterdir()) == [subject._checkpoint_name()]

    def failed(_pin):
        raise ValueError("confidential")
    monkeypatch.setattr(sys.modules["private_baseline"], "collect_baseline", failed)
    with pytest.raises(ValueError, match="^synthetic baseline refused$"):
        subject.collect_for_buyer(tmp_path, _OLD)
    assert sorted(path.name for path in tmp_path.iterdir()) == [subject._checkpoint_name()]
