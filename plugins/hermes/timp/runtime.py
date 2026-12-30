"""Core TIMP runtime for the Hermes Agent standalone plugin.

Handles zero-config Base mainnet defaults, verifier auto-install, 0o600 wallet management,
on-chain balance reads, local verifying proxy lifecycle, cryptographic proof inspection,
provider attestation checks, channel reclaim, and confirmed USDC withdrawals.

Security invariants:
  - Never print, log, or pass wallet private keys in CLI arguments or exceptions.
  - Never pass bearer tokens on subprocess command lines; use 0o600 token files or stdin.
  - Never disable TEE/GPU attestation verification.
  - Withdrawals require explicit user confirmation (preview by default).
"""

from __future__ import annotations

import atexit
import json
import os
import re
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
from typing import Any

DEFAULT_CHAIN_ID = 8453
DEFAULT_NETWORK_NAME = "Base"
DEFAULT_RPC_URL = "https://base-rpc.publicnode.com"
DEFAULT_EXPLORER = "https://basescan.org"
DEFAULT_MARKET_ADDRESS = "0x15753349264a3b813348ce38493f13859ab264f4"
DEFAULT_CONTRACT_ADDRESS = "0xb93dd3c9570d60fa8cf316b9cdf8a73430aba7d2"
DEFAULT_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
DEFAULT_MODEL = "Jaython/Qwen4-35B-A3B-FP8-Uncensored"
INSTALL_URL = (
    "https://raw.githubusercontent.com/TheFreeIntelligenceCompany/"
    "tee-inference-marketplace-protocol/master/install.sh"
)

_PACKAGE_DIR = Path(__file__).resolve().parent
BUNDLED_POLICY_PATH = _PACKAGE_DIR / "policy.json"
_ETH_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def hermes_home() -> Path:
    env = os.environ.get("HERMES_HOME", "").strip()
    return Path(env).expanduser() if env else Path.home() / ".hermes"


def rpc_url() -> str:
    return os.environ.get("TIMP_RPC_URL", "").strip() or DEFAULT_RPC_URL


def market_address() -> str:
    return os.environ.get("TIMP_MARKET_ADDRESS", "").strip() or DEFAULT_MARKET_ADDRESS


def contract_address() -> str:
    return os.environ.get("TIMP_CONTRACT_ADDRESS", "").strip() or DEFAULT_CONTRACT_ADDRESS


def policy_path() -> Path:
    override = os.environ.get("TIMP_MARKET_POLICY", "").strip()
    return Path(override).expanduser() if override else BUNDLED_POLICY_PATH


def redact_url(raw: str) -> str:
    """Return scheme://host[:port] so embedded RPC API keys are never displayed."""
    raw = raw.strip()
    if "://" not in raw:
        return raw
    scheme, rest = raw.split("://", 1)
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    host = authority.rsplit("@", 1)[-1]
    return f"{scheme}://{host}"


def is_valid_eth_address(addr: str) -> bool:
    return bool(_ETH_ADDR_RE.match(addr.strip()))


def format_units(amount: int, decimals: int, max_frac: int = 6) -> str:
    scale = 10 ** decimals
    whole = amount // scale
    frac = amount % scale
    frac_str = f"{frac:0{decimals}d}"[:max_frac]
    return f"{whole}.{frac_str}"


def find_timp_binary() -> Path | None:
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


def find_timp_python() -> Path | None:
    timp_py = os.environ.get("TIMP_PYTHON", "").strip()
    if timp_py and Path(timp_py).expanduser().is_file():
        return Path(timp_py).expanduser().resolve()
    venv_py = ".venv/Scripts/python.exe" if os.name == "nt" else ".venv/bin/python"
    cand = Path.home() / ".timp-demo" / "protocol" / venv_py
    if cand.is_file():
        return cand.resolve()
    timp_bin = find_timp_binary()
    if timp_bin is not None:
        py = timp_bin.with_name("python.exe" if os.name == "nt" else "python")
        if py.is_file():
            return py.resolve()
    return None


def find_nvattest(timp_bin: Path | None = None) -> Path | None:
    exe = "nvattest.exe" if os.name == "nt" else "nvattest"
    candidates: list[Path] = []
    if timp_bin is not None:
        candidates.append(timp_bin.parent / exe)
    candidates.append(Path.home() / ".local" / "bin" / exe)
    which = shutil.which(exe)
    if which:
        candidates.append(Path(which))
    for path in candidates:
        if path.is_file():
            return path.resolve()
    return None


def child_path(timp_bin: Path | None = None) -> str:
    dirs: list[str] = []
    if timp_bin is not None:
        dirs.append(str(timp_bin.parent))
    local_bin = str(Path.home() / ".local" / "bin")
    if os.path.isdir(local_bin) and local_bin not in dirs:
        dirs.append(local_bin)
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if entry and entry not in dirs:
            dirs.append(entry)
    return os.pathsep.join(dirs)


def ensure_verifier_installed() -> Path:
    """Ensure `timp` + `nvattest` are installed, auto-running install.sh when missing."""
    timp_bin = find_timp_binary()
    if timp_bin is not None and find_nvattest(timp_bin) is not None:
        return timp_bin
    if os.environ.get("TIMP_NO_AUTO_INSTALL", "").strip() == "1":
        raise RuntimeError(
            "TIMP verifier is not installed (auto-install disabled via TIMP_NO_AUTO_INSTALL=1)."
        )
    if os.name == "nt":
        raise RuntimeError(
            "Automatic TIMP verifier install is supported on macOS and Linux (or WSL on Windows)."
        )
    proc = subprocess.run(
        ["bash", "-c", f"curl -fsSL {INSTALL_URL} | bash"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        tail = " | ".join(detail.splitlines()[-6:])
        raise RuntimeError(f"TIMP verifier install failed: {tail}")
    timp_bin = find_timp_binary()
    if timp_bin is None:
        raise RuntimeError("TIMP installer finished, but `timp` binary was not found.")
    return timp_bin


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


def find_wallet_key_file() -> Path | None:
    """Locate existing wallet key (env -> $HERMES_HOME/timp -> ~/.hermes/timp -> ~/.typo/timp)."""
    override = os.environ.get("TIMP_WALLET_KEY_FILE", "").strip()
    if override:
        p = Path(override).expanduser()
        return p if p.is_file() else None
    for cand in (
        hermes_home() / "timp" / "wallet.key",
        Path.home() / ".hermes" / "timp" / "wallet.key",
        Path.home() / ".typo" / "timp" / "wallet.key",
    ):
        if cand.is_file():
            return cand
    return None


def _run_python_helper(script: str, stdin_payload: str = "", extra_env: dict[str, str] | None = None) -> str:
    py = find_timp_python()
    if py is None:
        raise RuntimeError("TIMP Python environment not found. Run `/timp setup` first.")
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONSTARTUP", None)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [str(py), "-I", "-c", script],
        input=stdin_payload,
        capture_output=True,
        text=True,
        env=env,
        timeout=90,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        raise RuntimeError(err)
    return proc.stdout.strip()


def derive_wallet_address(key_path: Path) -> str:
    """Derive checksummed Ethereum address from key_path without putting the key in argv."""
    addr_cache = key_path.with_suffix(".addr")
    if addr_cache.is_file():
        cached = addr_cache.read_text(encoding="utf-8").strip()
        if is_valid_eth_address(cached):
            return cached
    key_hex = key_path.read_text(encoding="utf-8").strip()
    address = _run_python_helper(
        "import sys; from eth_account import Account; print(Account.from_key(sys.stdin.read().strip()).address)",
        stdin_payload=key_hex,
    )
    if not is_valid_eth_address(address):
        raise RuntimeError("Failed to derive valid Ethereum address from wallet key.")
    addr_cache.write_text(address + "\n", encoding="utf-8")
    return address


def load_or_create_wallet() -> tuple[Path, str, bool]:
    """Return (key_path, address, created). Never overwrites an existing wallet."""
    existing = find_wallet_key_file()
    if existing is not None:
        return existing, derive_wallet_address(existing), False
    target = hermes_home() / "timp" / "wallet.key"
    raw_hex = "0x" + secrets.token_hex(32)
    _write_private(target, raw_hex + "\n")
    address = derive_wallet_address(target)
    return target, address, True


def _rpc_call(method: str, params: list[Any], timeout: float = 15.0) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(
        rpc_url(),
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "hermes-timp/0.1"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "error" in data:
        raise RuntimeError(f"RPC error: {data['error']}")
    return data["result"]


@dataclass(frozen=True)
class WalletBalances:
    chain_id: int
    eth_wei: int
    usdc_micro: int


def fetch_balances(address: str) -> WalletBalances:
    """Read live Base chain_id, ETH wei, and USDC micro-units via pure JSON-RPC."""
    chain_id = int(_rpc_call("eth_chainId", []), 16)
    eth_wei = int(_rpc_call("eth_getBalance", [address, "latest"]), 16)
    padded = address.lower().removeprefix("0x").rjust(64, "0")
    usdc_hex = _rpc_call("eth_call", [{"to": DEFAULT_USDC_ADDRESS, "data": "0x70a08231" + padded}, "latest"])
    usdc_micro = int(usdc_hex, 16) if usdc_hex and usdc_hex != "0x" else 0
    return WalletBalances(chain_id=chain_id, eth_wei=eth_wei, usdc_micro=usdc_micro)


def render_qr_ascii(payload: str) -> str | None:
    """Render an ASCII QR code if `qrcode` or `segno` is available; else None."""
    try:
        import qrcode  # type: ignore[import-not-found]
        qr = qrcode.QRCode(border=1)
        qr.add_data(payload)
        qr.make(fit=True)
        matrix = qr.get_matrix()
        lines = []
        for r in range(0, len(matrix), 2):
            top = matrix[r]
            bot = matrix[r + 1] if r + 1 < len(matrix) else [False] * len(top)
            row = []
            for t, b in zip(top, bot):
                if t and b:
                    row.append("█")
                elif t:
                    row.append("▀")
                elif b:
                    row.append("▄")
                else:
                    row.append(" ")
            lines.append("".join(row))
        return "\n".join(lines)
    except Exception:
        return None


@dataclass(frozen=True)
class ProxyEndpoint:
    base_url: str
    api_key: str
    managed: bool


def _http_healthz(root: str, timeout: float = 2.0) -> bool:
    try:
        req = urllib.request.Request(f"{root.rstrip('/')}/healthz", method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class LocalProxyManager:
    """Lazy loopback `timp up` manager shared by the standalone plugin's tools and commands."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._endpoint: ProxyEndpoint | None = None
        self._token_file: Path | None = None
        atexit.register(self.stop)

    def current(self) -> ProxyEndpoint | None:
        ext_url = os.environ.get("TIMP_PROXY_URL", "").strip()
        if ext_url:
            clean = ext_url.rstrip("/")
            if not clean.endswith("/v1"):
                clean = f"{clean}/v1"
            token = os.environ.get("TIMP_API_KEY", "").strip()
            return ProxyEndpoint(clean, token, False)
        with self._lock:
            if self._proc is not None and self._proc.poll() is not None:
                self._proc = None
                self._endpoint = None
            return self._endpoint

    def ensure_started(self, timeout: float = 30.0) -> ProxyEndpoint:
        ext_url = os.environ.get("TIMP_PROXY_URL", "").strip()
        if ext_url:
            clean = ext_url.rstrip("/")
            if not clean.endswith("/v1"):
                clean = f"{clean}/v1"
            token = os.environ.get("TIMP_API_KEY", "").strip()
            if not token:
                raise RuntimeError("TIMP_PROXY_URL is set, so TIMP_API_KEY must hold the bearer token of that proxy.")
            return ProxyEndpoint(clean, token, False)

        with self._lock:
            if self._proc is not None and self._proc.poll() is None and self._endpoint is not None:
                if _http_healthz(self._endpoint.base_url.removesuffix("/v1"), timeout=1.5):
                    return self._endpoint
                self._stop_locked()

            timp_bin = find_timp_binary()
            if timp_bin is None:
                raise RuntimeError("TIMP verifier is not installed. Run `/timp setup` first.")
            wallet_key = find_wallet_key_file()
            if wallet_key is None:
                raise RuntimeError("No TIMP wallet found. Run `/timp setup` first.")
            pol = policy_path()
            if not pol.is_file():
                raise RuntimeError(f"TIMP market policy missing: {pol}")

            runtime_dir = hermes_home() / "timp"
            runtime_dir.mkdir(parents=True, exist_ok=True)
            port = _free_loopback_port()
            token = secrets.token_hex(32)
            token_file = runtime_dir / f"standalone-proxy-{os.getpid()}.token"
            _write_private(token_file, token + "\n")
            log_path = runtime_dir / "proxy.log"

            env = os.environ.copy()
            env["PATH"] = child_path(timp_bin)
            env.setdefault("TIMP_RPC_URL", rpc_url())
            env.setdefault("TIMP_MARKET_ADDRESS", market_address())
            env.setdefault("TIMP_CONTRACT_ADDRESS", contract_address())
            env.setdefault("TIMP_EXPECTED_CHAIN_ID", str(DEFAULT_CHAIN_ID))
            env.setdefault("TIMP_MARKET_POLICY", str(pol))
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
                        tail = " | ".join(log_path.read_text(errors="replace").strip().splitlines()[-4:])
                    except OSError:
                        pass
                    self._cleanup_token(token_file)
                    raise RuntimeError(f"TIMP proxy exited (code {proc.returncode}): {tail}")
                if _http_healthz(root, timeout=1.0):
                    ep = ProxyEndpoint(f"{root}/v1", token, True)
                    self._proc = proc
                    self._endpoint = ep
                    self._token_file = token_file
                    return ep
                time.sleep(0.25)

            proc.terminate()
            self._cleanup_token(token_file)
            raise RuntimeError(f"TIMP proxy did not start within {timeout:.0f}s (see {log_path})")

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


_PROXY = LocalProxyManager()


def get_proxy() -> LocalProxyManager:
    return _PROXY


def fetch_proof(timeout: float = 5.0) -> dict[str, Any]:
    ep = _PROXY.current()
    if ep is None:
        raise RuntimeError("No local TIMP proxy is running yet. Send a TIMP request first.")
    root = ep.base_url.removesuffix("/v1")
    req = urllib.request.Request(
        f"{root}/timp/proof",
        headers={"Authorization": f"Bearer {ep.api_key}"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_private_inference(prompt: str, model: str | None = None, max_tokens: int = 1024, system: str | None = None) -> dict[str, Any]:
    """Execute one hardware-attested chat completion through the local verifying proxy."""
    ep = _PROXY.ensure_started()
    messages: list[dict[str, str]] = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    payload = {
        "model": (model or DEFAULT_MODEL).strip(),
        "messages": messages,
        "max_tokens": max(1, min(int(max_tokens), 4096)),
        "stream": False,
    }
    req = urllib.request.Request(
        f"{ep.base_url}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {ep.api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"TIMP inference failed (HTTP {exc.code}): {body}") from exc

    choices = data.get("choices") or []
    content = ""
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message") or {}
        content = msg.get("content") or ""
    proof: dict[str, Any] = {}
    try:
        proof = fetch_proof(timeout=4.0)
    except Exception:
        pass
    return {
        "model": data.get("model") or payload["model"],
        "answer": content,
        "usage": data.get("usage") or {},
        "timp": data.get("timp") or {},
        "proof_summary": {
            "provider": proof.get("provider_url") or proof.get("provider"),
            "meter": proof.get("meter"),
            "tls_spki": proof.get("tls_pubkey_sha256") or proof.get("tls_spki"),
            "channel_id": proof.get("channel_id"),
            "latest_job_id": proof.get("latest_job_id") or (data.get("timp") or {}).get("job_id"),
        },
    }


def verify_provider(provider_url: str | None = None) -> dict[str, Any]:
    """Run zero-cost Intel TDX + NVIDIA GPU attestation check via `timp market check` or `list`."""
    timp_bin = find_timp_binary()
    if timp_bin is None:
        raise RuntimeError("TIMP verifier is not installed. Run `/timp setup` first.")
    env = os.environ.copy()
    env["PATH"] = child_path(timp_bin)
    env.setdefault("TIMP_RPC_URL", rpc_url())
    env.setdefault("TIMP_MARKET_ADDRESS", market_address())
    env.setdefault("TIMP_CONTRACT_ADDRESS", contract_address())
    env.setdefault("TIMP_MARKET_POLICY", str(policy_path()))
    env.pop("PYTHONPATH", None)

    if provider_url and provider_url.strip():
        cmd = [str(timp_bin), "market", "check", provider_url.strip()]
    else:
        cmd = [str(timp_bin), "market", "list", DEFAULT_MODEL]

    proc = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    return {
        "ok": proc.returncode == 0,
        "command": " ".join(cmd[1:]),
        "output": out,
        "error": err if proc.returncode != 0 else "",
    }


def reclaim_channels() -> str:
    """Reclaim expired TIMP payment channels back into the user's wallet."""
    key_path = find_wallet_key_file()
    if key_path is None:
        raise RuntimeError("No TIMP wallet found. Run `/timp setup` first.")
    key_hex = key_path.read_text(encoding="utf-8").strip()
    script = """
import os, subprocess, sys
key = sys.stdin.read().strip()
env = os.environ.copy()
env["TIMP_BUYER_PRIVATE_KEY"] = key
cmd = [sys.executable, "-I", "-m", "timp", "reclaim", "--rpc-url", os.environ["TIMP_RPC_URL"], "--contract", os.environ["TIMP_CONTRACT"]]
p = subprocess.run(cmd, capture_output=True, text=True, env=env)
out = ((p.stdout or "") + "\\n" + (p.stderr or "")).strip()
if p.returncode != 0:
    raise SystemExit(out or f"reclaim failed ({p.returncode})")
print(out or "No expired channels to reclaim.")
"""
    return _run_python_helper(
        script,
        stdin_payload=key_hex,
        extra_env={"TIMP_RPC_URL": rpc_url(), "TIMP_CONTRACT": contract_address()},
    )


def withdraw_usdc(destination: str, *, confirm: bool = False) -> dict[str, Any]:
    """Preview (default) or execute (confirm=True) Base mainnet reclaim + USDC withdrawal."""
    dest = destination.strip()
    if not is_valid_eth_address(dest):
        raise ValueError(f"Invalid Base destination address: {dest!r} (expected 0x + 40 hex chars)")
    key_path = find_wallet_key_file()
    if key_path is None:
        raise RuntimeError("No TIMP wallet found. Run `/timp setup` first.")
    source = derive_wallet_address(key_path)
    bal = fetch_balances(source)
    if bal.chain_id != DEFAULT_CHAIN_ID:
        raise RuntimeError(f"Refusing to withdraw: RPC returned chain_id {bal.chain_id}, expected {DEFAULT_CHAIN_ID}")

    summary: dict[str, Any] = {
        "mode": "execute" if confirm else "preview",
        "network": DEFAULT_NETWORK_NAME,
        "from": source,
        "destination": dest,
        "eth": format_units(bal.eth_wei, 18, 6),
        "usdc": format_units(bal.usdc_micro, 6, 6),
    }
    if not confirm:
        summary["next_command"] = f"/timp withdraw {dest} --confirm"
        return summary

    if bal.eth_wei == 0:
        raise RuntimeError(f"Cannot withdraw: wallet {source} has 0 Base ETH for gas.")

    try:
        summary["reclaim"] = reclaim_channels()
    except Exception as exc:
        summary["reclaim_warning"] = str(exc)

    bal = fetch_balances(source)
    summary["usdc"] = format_units(bal.usdc_micro, 6, 6)
    if bal.usdc_micro == 0:
        summary["status"] = "no_free_usdc"
        return summary

    key_hex = key_path.read_text(encoding="utf-8").strip()
    transfer_script = """
import os, sys
from web3 import Web3
from eth_account import Account
key = sys.stdin.read().strip()
w3 = Web3(Web3.HTTPProvider(os.environ["TIMP_RPC_URL"]))
expected = int(os.environ["TIMP_CHAIN_ID"])
if w3.eth.chain_id != expected:
    raise RuntimeError(f"RPC chain_id {w3.eth.chain_id} != {expected}")
acct = Account.from_key(key)
usdc = w3.eth.contract(
    address=Web3.to_checksum_address(os.environ["TIMP_USDC_ADDR"]),
    abi=[{"name":"transfer","type":"function","stateMutability":"nonpayable","inputs":[{"name":"to","type":"address"},{"name":"amount","type":"uint256"}],"outputs":[{"name":"","type":"bool"}]}],
)
tx = usdc.functions.transfer(Web3.to_checksum_address(os.environ["TIMP_DEST"]), int(os.environ["TIMP_AMOUNT"])).build_transaction({
    "from": acct.address,
    "nonce": w3.eth.get_transaction_count(acct.address),
    "chainId": expected,
    "gas": 100000,
    "gasPrice": w3.eth.gas_price,
})
signed = acct.sign_transaction(tx)
raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
tx_hash = w3.eth.send_raw_transaction(raw)
tx_hex = tx_hash.hex()
if not tx_hex.startswith("0x"):
    tx_hex = "0x" + tx_hex
receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
status = receipt.get("status") if isinstance(receipt, dict) else getattr(receipt, "status", None)
block = receipt.get("blockNumber") if isinstance(receipt, dict) else getattr(receipt, "blockNumber", "")
print(f"{'CONFIRMED' if status == 1 else 'REVERTED'}|{tx_hex}|{block}")
"""
    res = _run_python_helper(
        transfer_script,
        stdin_payload=key_hex,
        extra_env={
            "TIMP_RPC_URL": rpc_url(),
            "TIMP_CHAIN_ID": str(DEFAULT_CHAIN_ID),
            "TIMP_USDC_ADDR": DEFAULT_USDC_ADDRESS,
            "TIMP_DEST": dest,
            "TIMP_AMOUNT": str(bal.usdc_micro),
        },
    )
    parts = res.split("|", 2)
    if len(parts) == 3 and parts[0] == "CONFIRMED":
        summary["status"] = "confirmed"
        summary["tx_hash"] = parts[1]
        summary["block"] = parts[2]
        summary["explorer_url"] = f"{DEFAULT_EXPLORER}/tx/{parts[1]}"
        return summary
    raise RuntimeError(f"USDC withdrawal did not confirm cleanly: {res}")
