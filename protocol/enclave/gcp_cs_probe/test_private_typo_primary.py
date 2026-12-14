"""Primary 128-token Typo path controls; all purchases stay synthetic."""

from pathlib import Path
import json
import secrets
import subprocess
import sys
from types import ModuleType, SimpleNamespace

import pytest

import private_trial
import private_typo
import qwen_typo


MARKER_PREFIX = "Repeat only this code, without extra words. "
CLEARANCE_SHA = "a" * 64
REPLACEMENT_SHA = "b" * 64


def _install_gate(monkeypatch, events, *, loads=None, replacements=None):
    gate = ModuleType("private_trial_gate")
    clearance = {"schema": "synthetic-clearance"}
    load_values = iter(loads) if loads is not None else None
    replacement_values = iter(replacements) if replacements is not None else None

    def load_clearance(path, sha256, instance, runtime, *, buyer_root):
        events.append("clearance")
        assert isinstance(path, Path) and sha256 == CLEARANCE_SHA
        assert instance == "timp-test:12345" and runtime == "runtime"
        assert isinstance(buyer_root, Path)
        if load_values is None:
            return dict(clearance)
        value = next(load_values)
        if isinstance(value, Exception):
            raise value
        return value

    def require_replacement(value, peer, approved, instance, runtime, **kwargs):
        events.append("replacement")
        assert value in (clearance, {"schema": "changed-clearance"})
        assert instance == "timp-test:12345" and runtime == "runtime"
        assert set(kwargs) == {"revoked", "expected_ueid"}
        if replacement_values is None:
            return REPLACEMENT_SHA
        result = next(replacement_values)
        if isinstance(result, Exception):
            raise result
        return result

    gate.load_clearance = load_clearance
    gate.require_replacement = require_replacement
    monkeypatch.setitem(sys.modules, "private_trial_gate", gate)
    return clearance


def _primary_args(tmp_path, **changes):
    args = dict(
        action="buy", case="one", runtime="runtime", keys=tmp_path, buyer="synthetic",
        typo=Path("/synthetic/typo"), revoked=(), outbox=None,
        wait_for_observer=True, expected_instance="timp-test:12345",
        require_boot_fingerprints=True, expected_ueid=None, trial_id="44",
        cancel_after_first_delta=False,
        no_order_record=tmp_path / "baseline.json", no_order_sha256=CLEARANCE_SHA,
    )
    args.update(changes)
    return SimpleNamespace(**args)


def _result(content):
    return dict(content=content, finish_reason="stop",
                usage=dict(uncached=50, cached=0, visible=3, reasoning=0))


def test_primary_typo_loads_clearance_before_accounts(monkeypatch, tmp_path):
    events = []
    gate = ModuleType("private_trial_gate")
    gate.load_clearance = lambda *args, **kwargs: events.append("clearance") or {"validated": True}
    gate.require_replacement = lambda *_args: "a" * 64
    monkeypatch.setitem(sys.modules, "private_trial_gate", gate)

    class StopAfterClearance(Exception):
        pass

    def accounts(*_args):
        events.append("accounts")
        raise StopAfterClearance

    monkeypatch.setattr(private_trial, "accounts", accounts)
    args = SimpleNamespace(
        action="buy", case="one", typo=Path("/synthetic/typo"),
        wait_for_observer=True, require_boot_fingerprints=True,
        expected_instance="timp-test:12345", expected_ueid=None,
        no_order_record=tmp_path / "baseline.json", no_order_sha256="a" * 64,
        runtime="sha256:" + "b" * 64, keys=tmp_path, buyer="synthetic",
    )

    with pytest.raises(StopAfterClearance):
        private_trial.buyer_case(args)

    assert events == ["clearance", "accounts"]


def test_primary_typo_request_is_exactly_128_and_legacy_default_stays_32():
    marker = secrets.token_hex(16)
    legacy = qwen_typo.approved_request(marker)
    assert legacy["max_tokens"] == 32

    primary = qwen_typo.approved_request(marker, max_tokens=128)
    assert primary["max_tokens"] == 128
    qwen_typo.validate(primary, marker=marker, max_tokens=128)
    with pytest.raises(ValueError):
        qwen_typo.validate(primary, marker=marker)
    with pytest.raises(ValueError):
        qwen_typo.validate(legacy, marker=marker, max_tokens=128)

    extra = dict(primary, temperature=0)
    with pytest.raises(ValueError):
        qwen_typo.validate(extra, marker=marker, max_tokens=128)
    for unsupported in (True, 64, 128.0):
        with pytest.raises(ValueError):
            qwen_typo.approved_request(marker, max_tokens=unsupported)


@pytest.mark.parametrize("missing", [
    "--wait-for-observer", "--require-boot-fingerprints", "--expected-instance",
])
def test_primary_typo_cli_rejects_missing_observer_control_before_buyer_setup(
        monkeypatch, capsys, tmp_path, missing):
    args = ["trial", "buy", "--case", "one", "--typo", "/synthetic/typo",
            "--wait-for-observer", "--require-boot-fingerprints",
            "--expected-instance", "timp-test:12345", "--runtime", "runtime",
            "--no-order-record", str(tmp_path / "baseline.json"),
            "--no-order-sha256", CLEARANCE_SHA,
            "--keys", str(tmp_path), "--buyer", "buyer"]
    index = args.index(missing)
    del args[index:index + (2 if missing == "--expected-instance" else 1)]
    monkeypatch.setattr(sys, "argv", args)
    monkeypatch.setattr(private_trial, "buyer_case", lambda _args: pytest.fail("buyer started"))
    with pytest.raises(SystemExit) as exc:
        private_trial.main()
    assert exc.value.code == 2
    error = capsys.readouterr().err
    if missing == "--expected-instance":
        assert "--expected-instance" in error
    else:
        assert "primary Typo" in error


def test_primary_typo_cli_passes_pinned_observer_args_to_existing_buyer_case(
        monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(private_trial, "buyer_case", lambda args: seen.append(args))
    monkeypatch.setattr(sys, "argv", [
        "trial", "buy", "--case", "one", "--typo", "/synthetic/typo",
        "--wait-for-observer", "--require-boot-fingerprints",
        "--expected-instance", "timp-test:12345", "--runtime", "runtime",
        "--no-order-record", str(tmp_path / "baseline.json"),
        "--no-order-sha256", CLEARANCE_SHA,
        "--keys", str(tmp_path), "--buyer", "buyer",
    ])
    private_trial.main()
    assert len(seen) == 1
    assert seen[0].case == "one" and seen[0].typo == Path("/synthetic/typo")
    assert seen[0].wait_for_observer and seen[0].require_boot_fingerprints
    assert seen[0].expected_instance == "timp-test:12345"
    assert seen[0].no_order_record == tmp_path / "baseline.json"
    assert seen[0].no_order_sha256 == CLEARANCE_SHA


@pytest.mark.parametrize("change", [
    "missing-record", "missing-sha", "uppercase-sha", "invalid-sha", "empty-record",
    "unsolicited-recover",
])
def test_primary_clearance_cli_flags_are_required_canonical_and_scoped(
        monkeypatch, capsys, tmp_path, change):
    args = ["trial", "buy", "--case", "one", "--typo", "/synthetic/typo",
            "--wait-for-observer", "--require-boot-fingerprints",
            "--expected-instance", "timp-test:12345", "--runtime", "runtime",
            "--no-order-record", str(tmp_path / "baseline.json"),
            "--no-order-sha256", CLEARANCE_SHA,
            "--keys", str(tmp_path), "--buyer", "buyer"]
    if change == "missing-record":
        args.remove("--no-order-record")
        args.remove(str(tmp_path / "baseline.json"))
    elif change == "missing-sha":
        args.remove("--no-order-sha256")
        args.remove(CLEARANCE_SHA)
    elif change == "uppercase-sha":
        args[args.index(CLEARANCE_SHA)] = CLEARANCE_SHA.upper()
    elif change == "invalid-sha":
        args[args.index(CLEARANCE_SHA)] = "z" * 64
    elif change == "empty-record":
        args[args.index(str(tmp_path / "baseline.json"))] = ""
    else:
        args[args.index("buy")] = "recover"
    monkeypatch.setattr(sys, "argv", args)
    monkeypatch.setattr(private_trial, "buyer_case", lambda _args: pytest.fail("buyer started"))

    with pytest.raises(SystemExit) as exc:
        private_trial.main()

    assert exc.value.code == 2
    assert capsys.readouterr().err


def test_primary_typo_buyer_uses_128_proof_marker_after_observer_gate(
        monkeypatch, tmp_path, capsys):
    from contextlib import nullcontext
    from types import SimpleNamespace

    events = []
    pin = "timp-test:12345"
    marker = "be" * 16
    chain = SimpleNamespace(open_tx="0xsynthetic")
    _install_gate(monkeypatch, events)

    def prove(_peer, _runtime, limit, **options):
        assert limit == 128
        assert options["expected_instance"] == pin
        events.append("proof")
        return object(), {"rejected": []}

    def fingerprints(_peer, _auth):
        events.append("fingerprints")
        return {"image": "synthetic"}

    def exercise(_executable, place, **options):
        assert options == {"marker": marker, "max_tokens": 128}
        events.append("typo")
        place({"messages": [
            {"role": "user", "content": MARKER_PREFIX + marker},
        ], "tools": []})

    monkeypatch.setattr(private_trial, "accounts", lambda *_: (events.append("accounts") or (object(), object())))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: (events.append("chain") or chain))
    monkeypatch.setattr(private_trial, "connect", lambda: nullcontext(object()))
    monkeypatch.setattr(private_trial, "prove", prove)
    monkeypatch.setattr(private_trial, "_required_boot_fingerprints", fingerprints)
    monkeypatch.setattr(private_trial, "_wait_for_observer", lambda: (
        events.append("gate") or "2026-12-13T12:00:00Z"))
    monkeypatch.setattr(private_trial.secrets, "token_hex", lambda n: (
        events.append(("marker", n)) or marker))
    monkeypatch.setattr(private_typo, "exercise", exercise)
    monkeypatch.setattr(private_trial, "PrivateFrameScanner", lambda value: (
        events.append(("scanner", value)) or SimpleNamespace(summary=lambda: {
            "frames_checked": 1, "marker_matches": 0,
        })))
    monkeypatch.setattr(private_trial, "purchase", lambda *_args, **_kw: (
        events.append("purchase") or None))

    private_trial.buyer_case(SimpleNamespace(
        action="buy", case="one", runtime="runtime", keys=tmp_path,
        buyer="buyer", typo=Path("/synthetic/typo"), revoked=(), outbox=None,
        wait_for_observer=True, expected_instance=pin,
        require_boot_fingerprints=True, expected_ueid=None,
        trial_id="41", cancel_after_first_delta=False,
        no_order_record=tmp_path / "baseline.json", no_order_sha256=CLEARANCE_SHA,
    ))
    assert events[:12] == ["clearance", "accounts", "chain", "proof", "fingerprints",
                           "replacement", "gate", "clearance", "replacement",
                           ("marker", 16), "typo", ("scanner", marker)]
    assert "purchase" in events
    lines = capsys.readouterr().out.splitlines()
    proof = json.loads(lines[0])
    assert proof["proof"] == "accepted"
    assert proof["baseline_sha256"] == CLEARANCE_SHA
    assert proof["replacement_sha256"] == REPLACEMENT_SHA
    assert marker not in "\n".join(lines)


def test_rejected_no_order_record_stops_before_buyer_accounts(monkeypatch, tmp_path, capsys):
    events = []
    _install_gate(monkeypatch, events, loads=[ValueError("private detail")])
    monkeypatch.setattr(private_trial, "accounts", lambda *_: pytest.fail("accounts loaded"))

    with pytest.raises(ValueError, match="no-order clearance rejected"):
        private_trial.buyer_case(_primary_args(tmp_path))

    assert events == ["clearance"]
    assert capsys.readouterr().out == ""


def test_rejected_replacement_stops_before_accepted_proof_report_or_go(
        monkeypatch, tmp_path, capsys):
    from contextlib import nullcontext

    events = []
    _install_gate(monkeypatch, events, replacements=[ValueError("private detail")])
    monkeypatch.setattr(private_trial, "accounts", lambda *_: (events.append("accounts") or (object(), object())))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: (events.append("chain") or object()))
    monkeypatch.setattr(private_trial, "connect", lambda: nullcontext(object()))
    monkeypatch.setattr(private_trial, "prove", lambda *_a, **_k: (
        events.append("proof") or (object(), {"rejected": []})))
    monkeypatch.setattr(private_trial, "_required_boot_fingerprints",
                        lambda *_: (events.append("fingerprints") or {"P05": "0" * 64}))
    monkeypatch.setattr(private_trial, "_wait_for_observer",
                        lambda: pytest.fail("GO read before replacement passed"))

    with pytest.raises(ValueError, match="no-order replacement rejected"):
        private_trial.buyer_case(_primary_args(tmp_path))

    assert events == ["clearance", "accounts", "chain", "proof", "fingerprints", "replacement"]
    assert capsys.readouterr().out == ""
    assert not (tmp_path / "trial-44-one").exists()


@pytest.mark.parametrize("failure", ["changed-record", "changed-summary", "changed-instance"])
def test_post_go_recheck_stops_before_observer_report_marker_archive_or_purchase(
        monkeypatch, tmp_path, capsys, failure):
    from contextlib import nullcontext

    events = []
    clearance = {"schema": "synthetic-clearance"}
    loads = [clearance, {"schema": "changed-clearance"} if failure == "changed-record" else clearance]
    replacements = [REPLACEMENT_SHA, "c" * 64] if failure == "changed-summary" else None
    _install_gate(monkeypatch, events, loads=loads, replacements=replacements)
    monkeypatch.setattr(private_trial, "accounts", lambda *_: (events.append("accounts") or (object(), object())))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: (events.append("chain") or object()))
    monkeypatch.setattr(private_trial, "connect", lambda: nullcontext(object()))
    monkeypatch.setattr(private_trial, "prove", lambda *_a, **_k: (
        events.append("proof") or (object(), {"rejected": []})))
    monkeypatch.setattr(private_trial, "_required_boot_fingerprints",
                        lambda *_: (events.append("fingerprints") or {"P05": "0" * 64}))
    args = _primary_args(tmp_path)

    def wait_for_go():
        events.append("go")
        if failure == "changed-instance":
            args.expected_instance = "timp-test:12346"
        return "2026-12-14T12:00:00Z"

    monkeypatch.setattr(private_trial, "_wait_for_observer", wait_for_go)
    monkeypatch.setattr(private_trial.secrets, "token_hex",
                        lambda *_: pytest.fail("marker generated before second gate"))
    monkeypatch.setattr(private_trial, "purchase",
                        lambda *_a, **_k: pytest.fail("purchase started before second gate"))

    with pytest.raises(ValueError, match="no-order (clearance|replacement) changed"):
        private_trial.buyer_case(args)

    assert "go" in events
    assert "purchase" not in events and "replacement" in events
    assert not any(line.get("observer_ready") for line in
                   (json.loads(raw) for raw in capsys.readouterr().out.splitlines()))
    assert not (tmp_path / "trial-44-one").exists()


def test_primary_typo_adapter_keeps_marker_on_stdin_and_configures_128(
        tmp_path, monkeypatch):
    captured = {}

    class FakeProcess:
        pass

    def fake_popen(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(qwen_typo.subprocess, "Popen", fake_popen)
    qwen_typo.launch(Path("/synthetic/typo"), tmp_path, "http://127.0.0.1:1/v1",
                     "synthetic-token", prompt_on_stdin=True, max_tokens=128)
    assert captured["kwargs"]["stdin"] == subprocess.PIPE
    assert qwen_typo.PROMPT not in captured["argv"]
    assert qwen_typo.read_json((tmp_path / "models.json").read_bytes())[
        "providers"]["timp"]["models"][0]["maxTokens"] == 128


@pytest.mark.skipif(not Path("~/develop/typo-timp-10b9cd/target/debug/typo").expanduser().is_file(),
                    reason="the TIMP Typo binary only exists on the Studio")
def test_real_typo_primary_profile_uses_loopback_adapter_and_matches_output():
    marker = secrets.token_hex(16)
    calls = []

    def purchase(chat):
        calls.append(chat)
        return _result(marker)

    binary = Path("~/develop/typo-timp-10b9cd/target/debug/typo").expanduser()
    assert private_typo.exercise(binary, purchase, marker=marker, max_tokens=128) is None
    assert calls == [{"messages": [
        {"role": "system", "content": qwen_typo.TYPO_SETTINGS["tokenizer"]["system_message"]},
        {"role": "user", "content": MARKER_PREFIX + marker},
    ], "tools": []}]
