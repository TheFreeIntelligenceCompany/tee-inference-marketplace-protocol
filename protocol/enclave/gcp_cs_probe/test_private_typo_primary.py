"""Primary 128-token Typo path controls; all purchases stay synthetic."""

from pathlib import Path
import secrets
import subprocess
import sys

import pytest

import private_trial
import private_typo
import qwen_typo


MARKER_PREFIX = "Repeat only this code, without extra words. "


def _result(content):
    return dict(content=content, finish_reason="stop",
                usage=dict(uncached=50, cached=0, visible=3, reasoning=0))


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
        "--keys", str(tmp_path), "--buyer", "buyer",
    ])
    private_trial.main()
    assert len(seen) == 1
    assert seen[0].case == "one" and seen[0].typo == Path("/synthetic/typo")
    assert seen[0].wait_for_observer and seen[0].require_boot_fingerprints
    assert seen[0].expected_instance == "timp-test:12345"


def test_primary_typo_buyer_uses_128_proof_marker_after_observer_gate(
        monkeypatch, tmp_path, capsys):
    from contextlib import nullcontext
    from types import SimpleNamespace

    events = []
    pin = "timp-test:12345"
    marker = "be" * 16
    chain = SimpleNamespace(open_tx="0xsynthetic")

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

    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), object()))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: chain)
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
    ))
    assert events[:6] == ["proof", "fingerprints", "gate", ("marker", 16), "typo",
                          ("scanner", marker)]
    assert "purchase" in events
    assert marker not in capsys.readouterr().out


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
