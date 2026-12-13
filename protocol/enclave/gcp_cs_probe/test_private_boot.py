"""Boot never accepts orders until the GPU isolation rehearsal completes."""
from types import SimpleNamespace
import subprocess
import sys

import pytest

import build_private_layer as build
import private_worker as worker


def test_ship_boot_controls_in_measured_image():
    for name in ("private_boot", "private_lifecycle_controls"):
        assert f"opt/timp/{name}.py" in build.SOURCE_ALLOWLIST.values()


@pytest.mark.parametrize("outcome", [None, ["P05", "P06"], ["P05", "P05", "P07"],
                                     ["P05", "P06", "P07", "P08"], RuntimeError()])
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
                        SimpleNamespace(run=lambda _: ["P05", "P06", "P07"]))
    private_boot.check("/model")


def test_boot_entrypoint_exits_with_fixed_code_and_no_diagnostic(monkeypatch, capsys):
    import private_boot

    monkeypatch.setattr(sys, "argv", ["private_boot.py", "/model"])
    monkeypatch.setattr(private_boot, "check", lambda _: (_ for _ in ()).throw(private_boot.StartupRefusal(82)))
    with pytest.raises(SystemExit) as exit_info:
        private_boot.main()
    assert exit_info.value.code == 82
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("outcome", ["ok", "nonzero", "timeout", "unconfirmed"])
def test_serve_only_after_separate_successful_rehearsal(monkeypatch, outcome):
    events = []
    server = SimpleNamespace(server_activate=lambda: events.append("activate"),
                             serve_forever=lambda: events.append("serve"))
    monkeypatch.setattr(worker.os, "getresuid", lambda: (10001,) * 3, raising=False)
    monkeypatch.setitem(sys.modules, "qwen_stage", SimpleNamespace(stage_model=lambda: "/model"))
    monkeypatch.setitem(sys.modules, "private_model_controls",
        SimpleNamespace(run=lambda _: ["M02", "M03", "M04", "M05", "M06", "M07", "M10"]))
    monkeypatch.setattr(worker, "server_context", lambda: (events.append("tls"), b"der"))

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
        return SimpleNamespace(stdout=b"passed\n" if outcome == "ok" else b"")

    monkeypatch.setattr(subprocess, "run", rehearse)
    if outcome == "ok":
        worker.start(server)
        assert events == ["rehearse", "tls", "activate", "serve"]
    else:
        with pytest.raises(SystemExit) as exit_info:
            worker.start(server)
        assert exit_info.value.code == {"nonzero": 73, "timeout": 72,
                                        "unconfirmed": 73}[outcome]
        assert events == ["rehearse"]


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
