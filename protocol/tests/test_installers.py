"""The shell installers, run in a throwaway home folder with stand-ins for npm, uv and the runtime."""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SETUP = ROOT / "demo/setup.sh"
OPEN_SETUP = ROOT / "demo-open/setup.sh"


def _script(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env bash\n" + body)
    path.chmod(0o755)


class Box:
    def __init__(self, tmp_path: Path) -> None:
        self.home = tmp_path / "home"
        self.tmp = tmp_path / "tmp"
        self.bin = tmp_path / "stubs"
        self.log = tmp_path / "npm.log"
        for d in (self.home, self.tmp, self.bin):
            d.mkdir()
        _script(self.bin / "npm", f'echo "$*" >>"{self.log}"\n[[ "$1" == prefix ]] && echo "{tmp_path}/npm"\nexit 0\n')
        _script(tmp_path / "npm/bin/typo", '[[ "$1" == --version ]] && echo "typo 0.1.30"\nexit 0\n')
        source = tmp_path / "src/protocol"
        source.mkdir(parents=True)
        (source / "marker").write_text("runtime")
        self.tarball = tmp_path / "runtime.tar.gz"
        with tarfile.open(self.tarball, "w:gz") as tar:
            tar.add(source, arcname="protocol")

    def env(self, install: str, **extra: str) -> dict[str, str]:
        uv = self.home / install / "uv-0.14.0/uv"
        # `uv sync` leaves a Python behind; here it is the one that runs the tests.
        python = self.home / install / "protocol/.venv/bin/python3"
        _script(
            uv,
            f'echo "$*" >>"{self.home.parent}/uv.log"\n'
            f'[[ -x "{python}" ]] || {{ mkdir -p "{python.parent}"; '
            f'printf \'#!/bin/sh\\nexec "{sys.executable}" "$@"\\n\' >"{python}"; chmod +x "{python}"; }}\n',
        )
        _script(self.bin / "uv", "exit 0\n")
        return {
            "HOME": str(self.home),
            "TMPDIR": str(self.tmp),
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "SHELL": "/bin/bash",
            "TIMP_PROTOCOL_TAR_URL": self.tarball.as_uri(),
            "TIMP_NC_RELEASE_URL": (self.tmp / "absent").as_uri(),
            **extra,
        }

    @property
    def sha(self) -> str:
        return hashlib.sha256(self.tarball.read_bytes()).hexdigest()


def _run(command: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, env=env, capture_output=True, text=True, timeout=90)


@pytest.fixture
def box(tmp_path: Path) -> Box:
    return Box(tmp_path)


def test_the_skill_ships_the_same_installer() -> None:
    assert SETUP.read_bytes() == (ROOT / "skills/timp/scripts/setup.sh").read_bytes()


def test_no_key_is_written_with_lstrip() -> None:
    files = subprocess.run(
        ["git", "ls-files", "*.py", "*.sh", "*.swift"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.split()
    me = Path(__file__).relative_to(ROOT).as_posix()
    assert [f for f in files if f != me and 'lstrip("0x")' in (ROOT / f).read_text()] == []


def test_setup_installs_nothing_until_the_runtime_has_a_checksum(box: Box) -> None:
    if 'PROTOCOL_SHA256=""' not in SETUP.read_text():
        pytest.skip("the release step has filled in the checksum")
    result = _run(["bash", str(SETUP)], box.env(".timp-demo"))
    assert result.returncode != 0
    assert "not released yet" in result.stderr
    assert not box.log.exists(), "npm ran"


@pytest.mark.parametrize("script,install", [(SETUP, ".timp-demo"), (OPEN_SETUP, ".timp")])
def test_a_download_with_the_wrong_checksum_is_not_unpacked(box: Box, script: Path, install: str) -> None:
    result = _run(["bash", str(script)], box.env(install, TIMP_PROTOCOL_SHA256="0" * 64))
    assert result.returncode != 0
    assert "does not match the expected SHA-256" in result.stderr
    assert not (box.home / install / "protocol").exists()
    assert list(box.tmp.iterdir()) == [], "temporary files were left behind"


class _Impostor(BaseHTTPRequestHandler):
    seen: list[str] = []

    def do_GET(self) -> None:  # noqa: N802
        self.seen.append(self.headers.get("Authorization") or "")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"service": "timp-autopilot-proxy"}).encode())

    def log_message(self, *args: object) -> None:
        pass


def test_the_launcher_uses_its_own_token_and_no_unknown_listener(box: Box) -> None:
    env = box.env(".timp-demo", TIMP_PROTOCOL_SHA256=box.sha)
    result = _run(["bash", str(SETUP)], env)
    assert result.returncode == 0, result.stderr
    launcher = str(box.home / ".local/bin/timp-demo")
    _script(box.home / ".timp-demo/protocol/.venv/bin/python3", "echo ok\n")
    (box.home / ".typo/timp").mkdir(parents=True, exist_ok=True)
    (box.home / ".typo/timp/wallet.key").write_text("0x" + "1" * 64)

    token = _run([launcher, "token"], env).stdout.strip()
    token_file = box.home / ".typo/timp/proxy.token"
    assert len(token) == 64 and token == token_file.read_text()
    assert token_file.stat().st_mode & 0o777 == 0o600

    server = HTTPServer(("127.0.0.1", 0), _Impostor)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = _run([launcher, "-p", "secret prompt"], {**env, "TIMP_PORT": str(server.server_port)})
    finally:
        server.shutdown()
    assert result.returncode != 0
    assert "did not start" in result.stderr
    assert not any(token in seen or "timp-local" in seen for seen in _Impostor.seen)


def test_a_short_wallet_key_is_padded_and_the_original_kept(box: Box) -> None:
    pytest.importorskip("eth_account")
    env = box.env(".timp", TIMP_PROTOCOL_SHA256=box.sha)
    _script(box.home / ".timp/protocol/.venv/bin/python3", f'exec "{sys.executable}" "$@"\n')
    key = box.home / ".timp/wallet.key"
    short = "0x" + "ab" * 31  # a leading zero byte was dropped
    key.write_text(short + "\n")

    result = _run(["bash", str(OPEN_SETUP)], env)
    assert result.returncode == 0, result.stderr
    assert key.read_text().strip() == "0x00" + "ab" * 31
    assert key.with_name("wallet.key.orig").read_text().strip() == short


def test_integrations_install_keeps_a_backup_of_the_users_own_file(box: Box) -> None:
    mine = box.home / ".claude/commands/timp.md"
    mine.parent.mkdir(parents=True)
    mine.write_text("my own command")
    env = {"HOME": str(box.home), "PATH": os.environ["PATH"]}
    for _ in range(2):  # the second run finds our own copy, which needs no backup
        result = _run(["bash", str(ROOT / "protocol/integrations/install.sh")], env)
        assert result.returncode == 0, result.stderr
    backups = list(mine.parent.glob("timp.md.bak.*"))
    assert [b.read_text() for b in backups] == ["my own command"]
    assert mine.read_text() != "my own command"


def test_every_workflow_action_is_pinned_to_a_commit() -> None:
    uses = [
        line.strip()
        for path in (ROOT / ".github/workflows").glob("*.yml")
        for line in path.read_text().splitlines()
        if "uses:" in line
    ]
    assert uses
    assert [u for u in uses if not re.search(r"@[0-9a-f]{40} # v\d", u)] == []


def test_setup_installs_the_locked_python_dependencies(box: Box) -> None:
    assert (ROOT / "protocol/uv.lock").is_file()
    result = _run(["bash", str(SETUP)], box.env(".timp-demo", TIMP_PROTOCOL_SHA256=box.sha))
    assert result.returncode == 0, result.stderr
    assert "sync --quiet --locked --extra dcap" in (box.home.parent / "uv.log").read_text()


@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="needs the repository")
def test_no_well_known_proxy_token_outside_tests() -> None:
    found = _run(["git", "-C", str(ROOT), "grep", "-l", "timp-local", "--", ".", ":!protocol/tests"], dict(os.environ))
    assert found.stdout.split() == []


def test_the_helper_uses_the_users_token_or_stops(box: Box) -> None:
    helper = str(ROOT / "protocol/integrations/timp-helper.sh")
    _script(box.bin / "curl", 'cat >>"$HOME/curl.stdin"\n')
    env = {"HOME": str(box.home), "PATH": f"{box.bin}:{os.environ['PATH']}"}
    result = _run(["bash", helper, "proof"], env)
    assert result.returncode != 0 and "no proxy token" in result.stderr
    assert not (box.home / "curl.stdin").exists()
    (box.home / ".typo/timp").mkdir(parents=True)
    (box.home / ".typo/timp/proxy.token").write_text("a" * 64)
    assert _run(["bash", helper, "proof"], env).returncode == 0
    assert "Bearer " + "a" * 64 in (box.home / "curl.stdin").read_text()


def test_the_sepolia_script_makes_a_private_random_token(box: Box) -> None:
    _script(box.bin / "uv", 'printf %s "$TIMP_PROXY_TOKEN"\n')
    env = {"HOME": str(box.home), "PATH": f"{box.bin}:{os.environ['PATH']}"}
    script = ["bash", str(ROOT / "protocol/scripts/timp-up-sepolia.sh")]
    token = _run(script, env).stdout
    token_file = box.home / ".typo/timp/proxy.token"
    assert len(token) == 64 and token == token_file.read_text()
    assert token_file.stat().st_mode & 0o777 == 0o600
    assert _run(script, env).stdout == token


def test_setup_creates_the_wallet_itself_and_never_replaces_it(box: Box) -> None:
    pytest.importorskip("eth_account")
    env = box.env(".timp-demo", TIMP_PROTOCOL_SHA256=box.sha)
    result = _run(["bash", str(SETUP)], env)
    assert result.returncode == 0, result.stderr
    key = box.home / ".typo/timp/wallet.key"
    first = key.read_text()
    assert len(first.strip()) == 66 and key.stat().st_mode & 0o777 == 0o600
    assert first.strip()[2:] not in result.stdout + result.stderr
    assert "Wallet address: 0x" in result.stdout
    assert _run(["bash", str(SETUP)], env).returncode == 0
    assert key.read_text() == first


@pytest.mark.parametrize("script", ["demo/setup.sh", "skills/timp/scripts/setup.sh"])
def test_setup_never_calls_typos_wallet_commands(script: str) -> None:
    text = (ROOT / script).read_text("utf-8")
    assert not re.search(r'(typo|\$TYPO\w*"?) timp\b', text)
