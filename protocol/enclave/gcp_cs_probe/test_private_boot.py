"""Boot never accepts orders until the GPU isolation rehearsal completes."""
from types import SimpleNamespace
import subprocess
import sys

import pytest

import build_private_layer as build
import private_worker as worker


FINGERPRINTS = {"P05": "1" * 64, "P06": "2" * 64, "P07": "3" * 64}


def test_ship_boot_controls_in_measured_image():
    for name in ("private_boot", "private_lifecycle_controls"):
        assert f"opt/timp/{name}.py" in build.SOURCE_ALLOWLIST.values()


@pytest.mark.parametrize("outcome", [None, [], {"P05": "1" * 64},
                                     {"P05": "1" * 64, "P06": "1" * 64, "P07": "3" * 64},
                                     {"P05": "0" * 64, "P06": "2" * 64, "P07": "3" * 64},
                                     {"P05": "1" * 64, "P06": "2" * 64, "P07": "3" * 64, "P08": "4" * 64},
                                     RuntimeError()])
def test_boot_rejects_missing_partial_duplicate_or_failed_controls(monkeypatch, outcome):
    import private_boot

    def run(path):
        assert path == "/model"
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setitem(sys.modules, "private_lifecycle_controls", SimpleNamespace(run=run))
    with pytest.raises(private_boot.StartupRefusal):
        private_boot.check("/model")


def test_boot_accepts_complete_controls(monkeypatch):
    import private_boot

    monkeypatch.setitem(sys.modules, "private_lifecycle_controls",
                        SimpleNamespace(run=lambda _: dict(FINGERPRINTS)))
    assert private_boot.check("/model") == FINGERPRINTS


@pytest.mark.parametrize("value", [
    None,
    [],
    {"P05": "1" * 64, "P06": "2" * 64},
    {"P05": "1" * 64, "P06": "2" * 64, "P07": "3" * 64, "P08": "4" * 64},
    {"P05": "1" * 64, "P06": "1" * 64, "P07": "3" * 64},
    {"P05": "0" * 64, "P06": "2" * 64, "P07": "3" * 64},
    {"P05": "A" * 64, "P06": "2" * 64, "P07": "3" * 64},
])
def test_validate_fingerprints_rejects_invalid_values(value):
    import private_boot

    with pytest.raises(ValueError, match="invalid lifecycle fingerprints") as error:
        private_boot.validate_fingerprints(value)
    assert str(error.value) == "invalid lifecycle fingerprints"


def test_validate_fingerprints_accepts_only_normal_dict():
    import private_boot

    class FingerprintDict(dict):
        pass

    assert private_boot.validate_fingerprints(dict(FINGERPRINTS)) == FINGERPRINTS
    with pytest.raises(ValueError, match="invalid lifecycle fingerprints"):
        private_boot.validate_fingerprints(FingerprintDict(FINGERPRINTS))


def test_boot_entrypoint_exits_with_fixed_code_and_no_diagnostic(monkeypatch, capsys):
    import private_boot

    monkeypatch.setattr(sys, "argv", ["private_boot.py", "/model"])
    monkeypatch.setattr(private_boot, "check", lambda _: (_ for _ in ()).throw(private_boot.StartupRefusal(82)))
    with pytest.raises(SystemExit) as exit_info:
        private_boot.main()
    assert exit_info.value.code == 82
    assert capsys.readouterr() == ("", "")


def test_boot_success_prints_only_ordered_fingerprints(monkeypatch, capsys):
    import private_boot

    monkeypatch.setattr(sys, "argv", ["private_boot.py", "/model"])
    monkeypatch.setattr(private_boot, "check", lambda _: dict(FINGERPRINTS))
    private_boot.main()
    assert capsys.readouterr() == (
        "passed " + " ".join(FINGERPRINTS[label] for label in ("P05", "P06", "P07")) + "\n",
        "",
    )


_DIGESTS = {"P05": "15" * 32, "P06": "16" * 32, "P07": "17" * 32}
_PASS = ("passed " + " ".join(_DIGESTS.values()) + "\n").encode()


@pytest.mark.parametrize("outcome", ["ok", "nonzero", "timeout", "unconfirmed",
                                     "legacy", "duplicate", "uppercase", "zero",
                                     "extra", "missing_lf", "trailing", "non_ascii"])
def test_serve_only_after_separate_successful_rehearsal(monkeypatch, outcome, tmp_path, capsys):
    events = []
    import contextlib
    broker = SimpleNamespace(require_alive=lambda: events.append("check"))
    monkeypatch.setitem(sys.modules, "private_broker", SimpleNamespace(
        launch=lambda: contextlib.nullcontext(broker)))
    monkeypatch.setitem(sys.modules, "private_serving_filter", SimpleNamespace(
        install_serving_policy=lambda _: events.append("lock")))
    server = SimpleNamespace(socket=object(), server_activate=lambda: events.append("activate"),
                             serve_forever=lambda: events.append("serve"))
    monkeypatch.setattr(worker.os, "getresuid", lambda: (10001,) * 3, raising=False)
    monkeypatch.setitem(sys.modules, "qwen_stage", SimpleNamespace(stage_model=lambda: "/model"))
    monkeypatch.setitem(sys.modules, "private_model_controls",
        SimpleNamespace(run=lambda _: ["M02", "M03", "M04", "M05", "M06", "M07", "M10"]))
    def context(*, boot_fingerprints):
        assert boot_fingerprints == _DIGESTS
        return events.append("tls"), b"der"

    monkeypatch.setattr(worker, "server_context", context)
    monkeypatch.setattr(worker, "TMP_ENTRY_WATCH_ROOT", tmp_path)

    def rehearse(argv, **kwargs):
        events.append("rehearse")
        assert argv == [sys.executable, "-I", "-B", "-u", "/opt/timp/private_boot.py", "/model"]
        assert kwargs["timeout"] == 540 and kwargs["check"] and kwargs["close_fds"]
        assert kwargs["stdin"] == kwargs["stderr"] == subprocess.DEVNULL
        assert kwargs["stdout"] == subprocess.PIPE
        if outcome == "nonzero":
            raise subprocess.CalledProcessError(1, argv)
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(argv, 540)
        return SimpleNamespace(stdout={
            "ok": _PASS,
            "unconfirmed": b"",
            "legacy": b"passed\n",
            "duplicate": _PASS.replace(b"17" * 32, b"15" * 32),
            "uppercase": _PASS.replace(b"15" * 32, b"AB" * 32),
            "zero": _PASS.replace(b"15" * 32, b"00" * 32),
            "extra": b"sensitive\n" + _PASS,
            "missing_lf": _PASS[:-1],
            "trailing": _PASS + b"\n",
            "non_ascii": _PASS[:-2] + b"\xff\n",
        }[outcome])

    monkeypatch.setattr(subprocess, "run", rehearse)
    if outcome == "ok":
        worker.start(server)
        assert events == ["lock", "check", "rehearse", "check", "tls", "activate", "serve"]
    else:
        with pytest.raises(SystemExit) as exit_info:
            worker.start(server)
        assert exit_info.value.code == (72 if outcome == "timeout" else 73)
        assert events == ["lock", "check", "rehearse"]
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("defect", ["open", "wrong_error", "callback"])
def test_unrestricted_boot_process_must_be_refused_before_keys(monkeypatch, defect):
    import private_boot
    import private_compute

    def incorrect(install, create):
        if defect == "wrong_error":
            raise RuntimeError("unrelated error")
        if defect == "callback":
            create()
            raise RuntimeError("socket allowed")

    monkeypatch.setattr(private_compute, "admit", incorrect)
    monkeypatch.setitem(sys.modules, "private_lifecycle_controls",
                        SimpleNamespace(run=lambda _: ["P05", "P06", "P07"]))
    with pytest.raises(private_boot.StartupRefusal):
        private_boot.check("/model")
