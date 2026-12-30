"""Managed local TIMP verifying proxy for Hermes Agent (`timp-provider`).

Zero-config Base mainnet defaults; lazy startup so non-TIMP Hermes users incur zero overhead.
Never logs or passes private keys or bearer tokens in CLI arguments.
"""

from __future__ import annotations

import atexit
import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CHAIN_ID = 8453
DEFAULT_RPC_URL = "https://base-rpc.publicnode.com"
DEFAULT_MARKET_ADDRESS = "0x15753349264a3b813348ce38493f13859ab264f4"
DEFAULT_CONTRACT_ADDRESS = "0xb93dd3c9570d60fa8cf316b9cdf8a73430aba7d2"
DEFAULT_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
DEFAULT_MODEL = "Jaython/Qwen4-35B-A3B-FP8-Uncensored"
DEFAULT_PROXY_URL = "http://127.0.0.1:8787/v1"
INSTALL_URL = (
    "https://raw.githubusercontent.com/TheFreeIntelligenceCompany/"
    "tee-inference-marketplace-protocol/master/install.sh"
)

_PACKAGE_DIR = Path(__file__).resolve().parent
BUNDLED_POLICY_PATH = _PACKAGE_DIR / "policy.json"


def _hermes_home() -> Path:
    env = os.environ.get("HERMES_HOME", "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".hermes"


def find_timp_binary() -> Path | None:
    """Locate `timp` next to TIMP_PYTHON, on PATH, in ~/.timp-demo, or in ~/.local/bin."""
    exe = "timp.exe" if os.name == "nt" else "timp"
    candidates: list[Path] = []
    timp_py = os.environ.get("TIMP_PYTHON", "").strip()
    if timp_py:
        candidates.append(Path(timp_py).expanduser().with_name(exe))
    which = shutil.which(exe)
    if which:
        candidates.append(Path(which))
    venv_bin = ".venv/Scripts" if os.name == "nt" else ".venv/bin"
    home = Path.home()
    candidates.append(home / ".timp-demo" / "protocol" / venv_bin / exe)
    candidates.append(home / ".local" / "bin" / exe)
    for path in candidates:
        if path.is_file():
            return path.resolve()
    return None


def find_wallet_key_file() -> Path | None:
    """Locate an existing TIMP wallet key (env -> ~/.hermes/timp -> ~/.typo/timp)."""
    override = os.environ.get("TIMP_WALLET_KEY_FILE", "").strip()
    if override:
        p = Path(override).expanduser()
        return p if p.is_file() else None
    for candidate in (
        _hermes_home() / "timp" / "wallet.key",
        Path.home() / ".hermes" / "timp" / "wallet.key",
        Path.home() / ".typo" / "timp" / "wallet.key",
    ):
        if candidate.is_file():
            return candidate
    return None


def resolve_policy_path() -> Path:
    override = os.environ.get("TIMP_MARKET_POLICY", "").strip()
    if override:
        return Path(override).expanduser()
    return BUNDLED_POLICY_PATH


def _child_path(timp_bin: Path) -> str:
    dirs: list[str] = [str(timp_bin.parent)]
    local_bin = str(Path.home() / ".local" / "bin")
    if local_bin not in dirs and os.path.isdir(local_bin):
        dirs.append(local_bin)
    existing = os.environ.get("PATH", "")
    if existing:
        for entry in existing.split(os.pathsep):
            if entry and entry not in dirs:
                dirs.append(entry)
    return os.pathsep.join(dirs)


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _http_healthz(base_root: str, timeout: float = 2.0) -> bool:
    try:
        req = urllib.request.Request(f"{base_root.rstrip('/')}/healthz", method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


@dataclass(frozen=True)
class ProxyEndpoint:
    base_url: str
    api_key: str
    managed: bool


class ManagedTimpProxy:
    """Thread-safe lazy manager for a local `timp up` verifying proxy."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._endpoint: ProxyEndpoint | None = None
        self._token_file: Path | None = None
        atexit.register(self.stop)

    def current(self) -> ProxyEndpoint | None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is not None:
                self._proc = None
                self._endpoint = None
            return self._endpoint

    def ensure_started(self, timeout: float = 30.0) -> ProxyEndpoint:
        # 1. Explicit external proxy URL takes precedence.
        ext_url = os.environ.get("TIMP_PROXY_URL", "").strip()
        if ext_url:
            clean = ext_url.rstrip("/")
            if not clean.endswith("/v1"):
                clean = f"{clean}/v1"
            token = os.environ.get("TIMP_API_KEY", "").strip()
            if not token:
                raise RuntimeError("TIMP_PROXY_URL is set, so TIMP_API_KEY must hold the bearer token of that proxy.")
            return ProxyEndpoint(base_url=clean, api_key=token, managed=False)

        with self._lock:
            if self._proc is not None and self._proc.poll() is None and self._endpoint is not None:
                root = self._endpoint.base_url.removesuffix("/v1")
                if _http_healthz(root, timeout=1.5):
                    return self._endpoint
                self._stop_locked()

            timp_bin = find_timp_binary()
            if timp_bin is None:
                raise RuntimeError(
                    "TIMP verifier (`timp`) is not installed. Run `/timp setup` in Hermes "
                    f"or `curl -fsSL {INSTALL_URL} | bash`."
                )
            wallet_key = find_wallet_key_file()
            if wallet_key is None:
                raise RuntimeError(
                    "No TIMP wallet found. Run `/timp setup` (or `hermes timp setup`) to create "
                    "a Base wallet and fund it with USDC + ~$0.05 Base ETH."
                )
            policy_path = resolve_policy_path()
            if not policy_path.is_file():
                raise RuntimeError(f"TIMP market policy not found at {policy_path}")

            runtime_dir = _hermes_home() / "timp"
            runtime_dir.mkdir(parents=True, exist_ok=True)
            port = _free_loopback_port()
            token = secrets.token_hex(32)
            token_file = runtime_dir / f"proxy-{os.getpid()}.token"
            _write_private(token_file, token + "\n")
            log_path = runtime_dir / "proxy.log"

            env = os.environ.copy()
            env["PATH"] = _child_path(timp_bin)
            env.setdefault("TIMP_RPC_URL", DEFAULT_RPC_URL)
            env.setdefault("TIMP_MARKET_ADDRESS", DEFAULT_MARKET_ADDRESS)
            env.setdefault("TIMP_CONTRACT_ADDRESS", DEFAULT_CONTRACT_ADDRESS)
            env.setdefault("TIMP_EXPECTED_CHAIN_ID", str(DEFAULT_CHAIN_ID))
            env.setdefault("TIMP_MARKET_POLICY", str(policy_path))
            env.pop("PYTHONPATH", None)
            env.pop("PYTHONSTARTUP", None)
            env.pop("TIMP_PROXY_TOKEN", None)
            env.pop("TIMP_PROXY_ALLOW_ORIGIN", None)

            cmd = [
                str(timp_bin),
                "up",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--bearer-token-file",
                str(token_file),
                "--private-key-file",
                str(wallet_key),
            ]
            log_file = open(log_path, "ab")
            try:
                proc = subprocess.Popen(
                    cmd,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=log_file,
                    start_new_session=(os.name != "nt"),
                )
            finally:
                log_file.close()

            root = f"http://127.0.0.1:{port}"
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    tail = ""
                    try:
                        tail = log_path.read_text(errors="replace").strip().splitlines()[-4:]
                        tail = " | ".join(tail)
                    except OSError:
                        pass
                    self._cleanup_token(token_file)
                    raise RuntimeError(f"TIMP verifying proxy exited early (code {proc.returncode}): {tail}")
                if _http_healthz(root, timeout=1.0):
                    ep = ProxyEndpoint(base_url=f"{root}/v1", api_key=token, managed=True)
                    self._proc = proc
                    self._endpoint = ep
                    self._token_file = token_file
                    return ep
                time.sleep(0.25)

            proc.terminate()
            self._cleanup_token(token_file)
            raise RuntimeError(f"TIMP verifying proxy did not become healthy within {timeout:.0f}s (see {log_path})")

    def stop(self) -> None:
        with self._lock:
            self._stop_locked()

    def _stop_locked(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.poll() is None:
                    self._proc.terminate()
                    self._proc.wait(timeout=5)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None
        if self._token_file is not None:
            self._cleanup_token(self._token_file)
            self._token_file = None
        self._endpoint = None

    @staticmethod
    def _cleanup_token(path: Path) -> None:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


_PROXY = ManagedTimpProxy()


def get_proxy() -> ManagedTimpProxy:
    return _PROXY


def fetch_proof(endpoint: ProxyEndpoint | None = None, timeout: float = 5.0) -> dict:
    """Read live cryptographic proof from `/timp/proof` without leaking tokens in argv."""
    ep = endpoint or _PROXY.current()
    if ep is None:
        ext_url = os.environ.get("TIMP_PROXY_URL", "").strip()
        if ext_url:
            clean = ext_url.rstrip("/")
            if not clean.endswith("/v1"):
                clean = f"{clean}/v1"
            ep = ProxyEndpoint(clean, os.environ.get("TIMP_API_KEY", "").strip(), False)
        else:
            raise RuntimeError("Local TIMP proxy is not running yet.")
    root = ep.base_url.removesuffix("/v1")
    req = urllib.request.Request(
        f"{root}/timp/proof",
        headers={"Authorization": f"Bearer {ep.api_key}"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))
