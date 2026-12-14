"""Opt-in local privacy workflow with distinct Linux user identities.

Run only in the restricted Linux ARM64 container documented by the task.
Attestation and model inference are synthetic. A passing test does not establish
hardware privacy or protection from the trusted root test harness.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import re
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

import pytest
import requests
from web3 import Web3

from private_linux_role_fixture import _scan


pytestmark = pytest.mark.skipif(
    os.environ.get("TIMP_TEST_LINUX_ROLES") != "1",
    reason="set TIMP_TEST_LINUX_ROLES=1 in the restricted Linux ARM64 container",
)


CHAIN_ID = 84532
DEPOSIT = 10_000
ROLE_NAMES = ("buyer", "worker", "seller", "keeper")
ROLE_UIDS = {role: 31001 + index for index, role in enumerate(ROLE_NAMES)}
ROLE_GIDS = {role: 31101 + index for index, role in enumerate(ROLE_NAMES)}
ROLE_TIMEOUT = 90
_ROLE_ERROR = re.compile(rb"role-error-[1-9][0-9]{0,3}\n")


class _HandoffBytes:
    def __init__(self, raw: bytes):
        self.__raw = raw

    def value(self) -> bytes:
        return self.__raw

    def clear(self) -> None:
        self.__raw = b""

    def __len__(self) -> int:
        return len(self.__raw)

    def __repr__(self) -> str:
        return f"<public handoff bytes: {len(self.__raw)}>"


def _require(value: bool, message: str) -> None:
    if not value:
        raise AssertionError(message) from None


def _container_gate(protocol_root: Path) -> None:
    _require(sys.platform.startswith("linux"), "restricted Linux container required")
    _require(platform.machine().lower() in {"aarch64", "arm64"}, "Linux ARM64 required")
    _require(sys.version_info[:3] == (3, 12, 16), "pinned Python version required")
    _require(os.geteuid() == 0 and os.getpid() == 1,
             "use a single-purpose container with pytest as PID 1")
    status = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith(("CapEff:", "CapBnd:")):
            key, value = line.split(":", 1)
            status[key] = int(value.strip(), 16)
    expected_caps = (1 << 6) | (1 << 7)  # CAP_SETGID and CAP_SETUID only.
    _require(status.get("CapEff") == expected_caps and status.get("CapBnd") == expected_caps,
             "container capability set is not restricted")
    _require({name for _, name in socket.if_nameindex()} == {"lo"},
             "container must have loopback only")
    routes = Path("/proc/net/route").read_text().splitlines()[1:]
    _require(all(row.split()[0] == "lo" for row in routes if row.split()),
             "container has a non-loopback IPv4 route")
    mount = _mount_for(Path("/tmp"))
    _require(mount is not None and mount["fstype"] == "tmpfs"
             and {"rw", "nosuid", "nodev"}.issubset(mount["options"]),
             "scratch must be writable tmpfs with nosuid and nodev")
    source_mount = _mount_for(protocol_root)
    _require(source_mount is not None and "ro" in source_mount["options"],
             "protocol source must be mounted read-only")


def _mount_for(path: Path):
    target = str(path.resolve())
    best = None
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        fields = left.split()
        mountpoint = fields[4].replace("\\040", " ")
        if target == mountpoint or target.startswith(mountpoint.rstrip("/") + "/"):
            if best is None or len(mountpoint) > len(best["mountpoint"]):
                right_fields = right.split()
                best = {"mountpoint": mountpoint, "fstype": right_fields[0],
                        "options": set(fields[5].split(",")) | set(right_fields[2].split(","))}
    return best


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _child_env(home: Path) -> dict[str, str]:
    return {
        "HOME": str(home), "PATH": "/usr/local/bin:/usr/bin:/bin",
        "TMPDIR": "/tmp", "NO_PROXY": "*", "no_proxy": "*",
        "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
    }


def _command(helper_dir: Path, protocol_root: Path, args: list[str]) -> list[str]:
    bootstrap = (
        "import sys; "
        f"sys.path.insert(0, {str(protocol_root)!r}); "
        f"sys.path.insert(0, {str(helper_dir)!r}); "
        "from private_linux_role_fixture import main; main()"
    )
    return [sys.executable, "-I", "-B", "-c", bootstrap, *args]


def _invoke(helper_dir: Path, protocol_root: Path, role: str, mode: str,
            args: list[str], *, input_bytes: bytes | None = None,
            timeout: int = ROLE_TIMEOUT) -> subprocess.CompletedProcess:
    home = Path(_ROLE_HOMES[role])
    command_args = [mode, *args]
    try:
        proc = subprocess.run(
            _command(helper_dir, protocol_root, command_args),
            input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, check=False, env=_child_env(home),
            user=ROLE_UIDS[role], group=ROLE_GIDS[role], extra_groups=(), close_fds=True,
        )
    except Exception:
        raise AssertionError("isolated role process did not complete") from None
    return proc


_ROLE_HOMES: dict[str, str] = {}


def _invoke_running(helper_dir: Path, protocol_root: Path, role: str,
                    args: list[str]) -> subprocess.Popen:
    home = Path(_ROLE_HOMES[role])
    try:
        return subprocess.Popen(
            _command(helper_dir, protocol_root, args),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=_child_env(home), user=ROLE_UIDS[role], group=ROLE_GIDS[role], extra_groups=(),
            close_fds=True,
        )
    except Exception:
        raise AssertionError("isolated role process could not start") from None


def _json_object(raw: bytes) -> dict:
    try:
        lines = raw.splitlines()
        if len(lines) != 1:
            raise ValueError
        value = json.loads(lines[0])
    except Exception:
        raise AssertionError("isolated role returned malformed status") from None
    if not isinstance(value, dict):
        raise AssertionError("isolated role returned malformed status") from None
    return value


def _read_line(proc: subprocess.Popen, timeout: int = ROLE_TIMEOUT) -> bytes:
    if proc.stdout is None:
        raise AssertionError("isolated role output channel missing") from None
    ready, _, _ = select.select([proc.stdout], [], [], timeout)
    if not ready:
        code = _popen_error_code(proc)
        if code is not None:
            raise AssertionError(code) from None
        raise AssertionError("isolated role readiness timed out") from None
    line = proc.stdout.readline(65537)
    if not line or len(line) > 65536 or not line.endswith(b"\n"):
        code = _popen_error_code(proc)
        if code is not None:
            raise AssertionError(code) from None
        raise AssertionError("isolated role output channel incomplete") from None
    return line


def _role_error_code(raw: bytes | None) -> str | None:
    if not isinstance(raw, bytes) or len(raw) > 32 or _ROLE_ERROR.fullmatch(raw) is None:
        return None
    return raw[:-1].decode("ascii")


def _popen_error_code(proc: subprocess.Popen) -> str | None:
    if proc.poll() is None or proc.stderr is None:
        return None
    try:
        raw = proc.stderr.read(33)
    except Exception:
        return None
    return _role_error_code(raw)


def _role_result(proc: subprocess.CompletedProcess, *, status_on_stdout: bool = True) -> dict:
    if proc.returncode != 0:
        code = _role_error_code(proc.stderr)
        if code is not None:
            raise AssertionError(code) from None
        raise AssertionError("isolated role operation failed") from None
    channel = proc.stdout if status_on_stdout else proc.stderr
    result = _json_object(channel)
    if status_on_stdout and proc.stderr:
        raise AssertionError("isolated role wrote unexpected diagnostics") from None
    return result


def _deploy(w3: Web3, artifact_path: Path, *args):
    try:
        artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
        factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
        receipt = w3.eth.wait_for_transaction_receipt(
            factory.constructor(*args).transact({"from": w3.eth.accounts[0], "gas": 6_000_000})
        )
        if int(receipt.status) != 1:
            raise ValueError
        return w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])
    except Exception:
        raise AssertionError("local contract setup failed") from None


def _rpc(port: int) -> Web3:
    session = requests.Session()
    session.trust_env = False
    return Web3(Web3.HTTPProvider(f"http://127.0.0.1:{port}",
                                  request_kwargs={"timeout": 5}, session=session))


def _fingerprint_scan(chunks: list[bytes], tags: list[dict]) -> tuple[int, int]:
    try:
        return _scan(chunks, tags)
    except Exception:
        raise AssertionError("bounded privacy scan could not complete") from None


def _scan_transactions(w3: Web3, tags: list[dict], last_block: int) -> tuple[int, int, int]:
    chunks: list[bytes] = []
    tx_count = 0
    log_count = 0
    try:
        for number in range(last_block + 1):
            block = w3.eth.get_block(number, full_transactions=True)
            for tx in block.transactions:
                payload = bytes(tx.input)
                if payload:
                    chunks.append(payload)
                    tx_count += 1
                receipt = w3.eth.get_transaction_receipt(tx.hash)
                for entry in receipt.logs:
                    raw = b"".join(bytes(part) for part in entry.topics) + bytes(entry.data)
                    if raw:
                        chunks.append(raw)
                        log_count += 1
    except Exception:
        chunks.clear()
        block = tx = receipt = None
        payload = raw = b""
        raise AssertionError("local public transaction capture incomplete") from None
    if not chunks:
        raise AssertionError("local public transaction capture empty") from None
    try:
        checked, matches = _fingerprint_scan(chunks, tags)
    finally:
        chunks.clear()
    if matches:
        block = tx = receipt = None
        payload = raw = b""
        raise AssertionError("private marker or key observed in local public transaction data") from None
    return tx_count, log_count, checked


def _run_anvil(anvil: str, port: int) -> subprocess.Popen:
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp", "NO_PROXY": "*", "no_proxy": "*"}
    try:
        return subprocess.Popen(
            [anvil, "--host", "127.0.0.1", "--port", str(port),
             "--chain-id", str(CHAIN_ID), "--block-base-fee-per-gas", "1", "--silent"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=env, user=31990, group=32090, extra_groups=(), close_fds=True,
        )
    except Exception:
        raise AssertionError("loopback Anvil could not start") from None


def _scan_output(result: subprocess.CompletedProcess | tuple[bytes, bytes], tags: list[dict]) -> tuple[int, int]:
    if isinstance(result, tuple):
        stdout, stderr = result
    else:
        stdout, stderr = result.stdout, result.stderr
    checked, matches = _fingerprint_scan([stdout, stderr], tags)
    if matches:
        raise AssertionError("private marker or key observed in role output") from None
    return checked, matches


def test_private_purchase_isolated_across_linux_roles():
    protocol_root = Path(__file__).resolve().parents[2]
    _container_gate(protocol_root)
    helper_dir = Path(__file__).resolve().parent
    anvil = shutil.which("anvil")
    _require(bool(anvil), "pinned Anvil binary unavailable")
    try:
        version = subprocess.run([anvil, "--version"], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 timeout=5, check=False, env={"PATH": "/usr/local/bin:/usr/bin:/bin"})
    except Exception:
        raise AssertionError("pinned Anvil version check failed") from None
    _require(version.returncode == 0 and b"1.9.0" in version.stdout,
             "pinned Anvil version mismatch")
    mock_artifact = protocol_root / "contracts/out/MockUSDC.sol/MockUSDC.json"
    delivery_artifact = protocol_root / "contracts/out/DeliveryChannel.sol/DeliveryChannel.json"
    _require(mock_artifact.is_file() and delivery_artifact.is_file(),
             "local contract artifacts unavailable")

    base = Path(tempfile.mkdtemp(prefix="timp-linux-role-", dir="/tmp"))
    os.chmod(base, 0o1777)
    for role in ROLE_NAMES:
        _ROLE_HOMES[role] = str(base / role)
    config_path = base / "public-config.json"
    config_path.touch(mode=0o600, exist_ok=False)
    config_path.chmod(0o444)
    anvil_port = _free_port()
    buyer_port, collector_port = _free_port(), _free_port()
    while buyer_port == anvil_port:
        buyer_port = _free_port()
    while collector_port in {anvil_port, buyer_port}:
        collector_port = _free_port()
    anvil_proc = _run_anvil(anvil, anvil_port)
    worker_proc = None
    summary: dict[str, Any] = {}
    try:
        rpc = _rpc(anvil_port)
        for _ in range(100):
            if anvil_proc.poll() is not None:
                raise AssertionError("local Anvil exited before startup") from None
            if rpc.is_connected():
                break
            time.sleep(0.05)
        _require(rpc.is_connected() and int(rpc.eth.chain_id) == CHAIN_ID,
                 "loopback Anvil chain mismatch")
        token = _deploy(rpc, mock_artifact)
        delivery = _deploy(rpc, delivery_artifact, token.address)
        contract_address = Web3.to_checksum_address(delivery.address)
        token_address = Web3.to_checksum_address(token.address)

        # Each role creates its own private home after the runner drops uid/gid.
        prepared: dict[str, dict] = {}
        prepare_outputs: dict[str, subprocess.CompletedProcess] = {}
        for role in ROLE_NAMES:
            proc = _invoke(helper_dir, protocol_root, role, "prepare",
                           [role, _ROLE_HOMES[role]])
            record = _role_result(proc)
            _require(record.get("role") == role and record.get("uid") == ROLE_UIDS[role]
                     and record.get("gid") == ROLE_GIDS[role], "role identity mismatch")
            prepared[role] = record
            prepare_outputs[role] = proc
        # Actors can traverse the shared parent but cannot create or replace
        # siblings after their private homes exist.
        os.chmod(base, 0o711)
        _require(stat.S_IMODE(base.stat().st_mode) == 0o711 and base.stat().st_uid == 0,
                 "shared role parent is not read-only to actors")

        seller = prepared["seller"].get("address")
        keeper = prepared["keeper"].get("address")
        buyer = prepared["buyer"].get("address")
        meter = prepared["worker"].get("meter")
        signer = prepared["worker"].get("signer")
        _require(all(isinstance(x, str) and x.startswith("0x") for x in
                     (seller, keeper, buyer, meter, signer)), "role public identity missing")
        _require(len({seller.lower(), keeper.lower(), buyer.lower(), meter.lower(), signer.lower()}) == 5,
                 "role key collision")
        token.functions.mint(buyer, DEPOSIT).transact({"from": rpc.eth.accounts[0]})
        for address in (buyer, keeper):
            answer = rpc.provider.make_request("anvil_setBalance", [address, hex(10**18)])
            _require("error" not in answer, "local test funding failed")

        from private_release import release_plan
        runtime = release_plan()["expected_runtime"]
        roles = {role: {"home": _ROLE_HOMES[role], "uid": ROLE_UIDS[role], "gid": ROLE_GIDS[role]}
                 for role in ROLE_NAMES}
        secret_tags = {role: record["secret_tags"] for role, record in prepared.items()}
        secret_tags_by_file = {role: record["secret_tags_by_file"]
                               for role, record in prepared.items()}
        marker_tags = {
            "buyer": prepared["buyer"]["marker_tags"],
            "worker": [],
        }
        _require(bool(marker_tags["buyer"]) and prepared["buyer"].get("positive_controls") ==
                 len(marker_tags["buyer"]), "buyer scanner positive controls incomplete")
        all_marker_tags = marker_tags["buyer"]
        all_secret_tags = [tag for tags in secret_tags.values() for tag in tags]
        scan_tags = {}
        foreign_secrets = {}
        for role in ROLE_NAMES:
            own_marker = marker_tags.get(role, [])
            own_set = {(x["length"], x["sha256"]) for x in own_marker}
            markers_for_role = [x for x in all_marker_tags if (x["length"], x["sha256"]) not in own_set]
            foreign = [tag for other, tags in secret_tags.items() if other != role for tag in tags]
            foreign_secrets[role] = foreign
            scan_tags[role] = markers_for_role + foreign
        config = {
            "chain_id": CHAIN_ID, "rpc": f"http://127.0.0.1:{anvil_port}",
            "contract": contract_address, "token": token_address, "seller": seller,
            "keeper": keeper, "buyer": buyer, "meter": meter, "signer": signer,
            "buyer_port": buyer_port, "collector_port": collector_port,
            "runtime": runtime, "protocol_root": str(protocol_root), "roles": roles,
            "all_marker_tags": all_marker_tags, "all_secret_tags": all_secret_tags,
            "role_secret_tags": secret_tags, "role_secret_tags_by_file": secret_tags_by_file,
            "scan_tags": {"all_markers": all_marker_tags,
                          "foreign_secrets": foreign_secrets, **scan_tags},
        }
        # The only shared file contains public endpoints, identities and
        # one-way scan fingerprints. No canary text, key, or claim is stored.
        config_raw = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
        config_path.chmod(0o600)
        config_path.write_bytes(config_raw)
        config_path.chmod(0o444)
        _require(config_path.stat().st_size == len(config_raw), "public role config write incomplete")

        # Read and write denial are checked from each unprivileged source UID
        # while every target home and private probe exists.
        boundary_checks = 0
        for role in ROLE_NAMES:
            proc = _invoke(helper_dir, protocol_root, role, "boundaries", [role, str(config_path)])
            record = _role_result(proc)
            _require(record.get("checks") == 6 and record.get("uid") == ROLE_UIDS[role]
                     and record.get("gid") == ROLE_GIDS[role], "role boundary controls incomplete")
            _scan_output(proc, all_marker_tags + all_secret_tags)
            boundary_checks += record["checks"]
        _require(boundary_checks == 24, "role boundary control count mismatch")

        # Start the mock worker first; its only network sockets bind loopback.
        worker_proc = _invoke_running(helper_dir, protocol_root, "worker",
                                      ["worker", str(config_path)])
        worker_ready_raw = _read_line(worker_proc)
        worker_ready = _json_object(worker_ready_raw)
        _require(worker_ready.get("role") == "worker" and worker_ready.get("uid") == ROLE_UIDS["worker"]
                 and worker_ready.get("meter") == meter and worker_ready.get("signer") == signer,
                 "synthetic worker did not become ready")
        marker_tags["worker"] = worker_ready.get("output_tags")
        _require(isinstance(marker_tags["worker"], list) and bool(marker_tags["worker"])
                 and worker_ready.get("positive_controls") == len(marker_tags["worker"]),
                 "worker output marker or scanner positive control missing")
        all_marker_tags = marker_tags["buyer"] + marker_tags["worker"]
        _require({(item["length"], item["sha256"]) for item in marker_tags["buyer"]}.isdisjoint(
            {(item["length"], item["sha256"]) for item in marker_tags["worker"]}),
            "input and output canaries must be independent")
        for proc in prepare_outputs.values():
            _scan_output(proc, all_marker_tags + all_secret_tags)
        for role in ROLE_NAMES:
            config["scan_tags"][role] = all_marker_tags + config["scan_tags"]["foreign_secrets"][role]
        config["scan_tags"]["all_markers"] = all_marker_tags
        config_raw = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
        config_path.chmod(0o600)
        config_path.write_bytes(config_raw)
        config_path.chmod(0o444)
        _scan_output((worker_ready_raw, b""), all_marker_tags + all_secret_tags)

        buyer_proc = _invoke(helper_dir, protocol_root, "buyer", "buy",
                             [str(config_path)], timeout=ROLE_TIMEOUT)
        buyer_result = _role_result(buyer_proc)
        _require(buyer_result.get("address") == buyer
                 and buyer_result.get("sent_frames", 0) >= 2
                 and buyer_result.get("received_frames", 0) >= 2
                 and buyer_result.get("frame_matches") == 0 and buyer_result.get("file_matches") == 0,
                 "buyer purchase or sealed-frame capture incomplete")
        _require(buyer_result.get("input_tags") == marker_tags["buyer"],
                 "buyer input marker fingerprint mismatch")
        output_tags = buyer_result.get("output_tags")
        _require(output_tags == marker_tags["worker"], "buyer received unexpected output marker")
        all_scan_tags = all_marker_tags + all_secret_tags
        _scan_output(buyer_proc, all_scan_tags)

        # Seller collects a single encrypted claim and exports only the public
        # canonical handoff bytes. Fingerprints are one-way scan inputs only.
        seller_proc = _invoke(helper_dir, protocol_root, "seller", "seller",
                              [str(config_path)], timeout=ROLE_TIMEOUT)
        if seller_proc.returncode != 0:
            failure_code = _role_error_code(seller_proc.stderr)
            seller_proc.stdout = b""
            seller_proc.stderr = b""
            raise AssertionError(failure_code or "seller collector/export failed") from None
        handoff = _HandoffBytes(seller_proc.stdout)
        seller_proc.stdout = b""
        seller_status = _json_object(seller_proc.stderr)
        _require(len(handoff) > 0 and seller_status.get("role") == "seller"
                 and seller_status.get("sent_frames", 0) >= 1
                 and seller_status.get("received_frames", 0) >= 1
                 and seller_status.get("file_matches") == 0
                 and seller_status.get("frame_matches") == 0,
                 "seller collector capture incomplete")
        handoff_size = len(handoff)
        checked, matches = _fingerprint_scan([handoff.value()], all_scan_tags)
        _require(matches == 0 and checked > 0, "private marker observed in public handoff")
        _scan_output((handoff.value(), seller_proc.stderr), all_scan_tags)
        try:
            public_handoff = json.loads(handoff.value())
            if (set(public_handoff) != {"buyer", "meter", "envelope"}
                    or public_handoff["buyer"] != buyer or public_handoff["meter"] != meter):
                raise ValueError
            envelope = public_handoff["envelope"]
            channel = envelope["channel"]
            job = envelope["receipt"]["job"]
            if not (isinstance(channel, str) and isinstance(job, str)
                    and len(channel) == 66 and channel.startswith("0x")
                    and len(job) == 66 and job.startswith("0x")):
                raise ValueError
        except Exception:
            raise AssertionError("public handoff was malformed") from None

        # Keeper consumes only the explicit bytes from the seller pipe.
        keeper_proc = _invoke(helper_dir, protocol_root, "keeper", "keeper",
                              [str(config_path)], input_bytes=handoff.value(),
                              timeout=ROLE_TIMEOUT)
        handoff.clear()
        keeper_result = _role_result(keeper_proc)
        _require(keeper_result.get("state") == "settled" and keeper_result.get("amount") == 24
                 and keeper_result.get("channel") == channel[2:]
                 and keeper_result.get("job") == job[2:]
                 and keeper_result.get("file_matches") == 0,
                 "keeper settlement or private-file scan incomplete")
        tx_hash = keeper_result.get("tx")
        _require(isinstance(tx_hash, str) and len(tx_hash) == 66 and tx_hash.startswith("0x"),
                 "keeper transaction reference missing")
        _scan_output(keeper_proc, all_scan_tags)

        # Wait for worker and collector to exit before the buyer starts a new
        # recovery process under the same UID. No actor shares its writable home.
        if worker_proc.poll() is None:
            try:
                worker_stdout, worker_stderr = worker_proc.communicate(timeout=ROLE_TIMEOUT)
            except Exception:
                raise AssertionError("synthetic worker did not shut down") from None
        else:
            worker_stdout, worker_stderr = worker_proc.communicate(timeout=5)
        if worker_proc.returncode != 0 or worker_stderr:
            raise AssertionError(_role_error_code(worker_stderr) or "worker capture incomplete") from None
        worker_status = _json_object(worker_stdout)
        _require(worker_status.get("role") == "worker"
                 and worker_status.get("sent_frames", 0) >= 3
                 and worker_status.get("received_frames", 0) >= 3
                 and worker_status.get("frame_matches") == 0 and worker_status.get("file_matches") == 0
                 and worker_status.get("collector_records") == 1
                 and worker_status.get("input_tags") == marker_tags["buyer"],
                 "worker frame or file capture incomplete")
        _scan_output((worker_stdout, worker_stderr), all_scan_tags)

        rpc_receipt = rpc.eth.get_transaction_receipt(tx_hash)
        _require(int(rpc_receipt.status) == 1, "local settlement transaction failed")
        local_contract = rpc.eth.contract(address=contract_address,
                                          abi=json.loads(delivery_artifact.read_text())["abi"])
        credited = int(local_contract.functions.credit(seller).call())
        _require(credited == 24 and bool(local_contract.functions.paidJob(bytes.fromhex(channel[2:]),
                                                                            bytes.fromhex(job[2:])).call()),
                 "local seller credit does not match the settled claim")
        last_block = int(rpc.eth.block_number)
        tx_count, log_count, public_checked = _scan_transactions(rpc, all_scan_tags, last_block)
        _require(tx_count > 0 and log_count > 0 and public_checked > 0,
                 "public transaction and log capture incomplete")

        # Fresh buyer recovery occurs after all other role processes have exited.
        config["tx"] = tx_hash
        config["channel"] = channel[2:]
        config["job"] = job[2:]
        config_raw = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
        config_path.chmod(0o600)
        config_path.write_bytes(config_raw)
        config_path.chmod(0o444)
        recover_proc = _invoke(helper_dir, protocol_root, "buyer", "recover",
                               [str(config_path)])
        recovered = _role_result(recover_proc)
        _require(recovered.get("recovered") is True and recovered.get("wrong_reader_rejected") is True
                 and recovered.get("amount") == 24 and recovered.get("file_matches") == 0,
                 "fresh buyer recovery or wrong-reader refusal incomplete")
        _scan_output(recover_proc, all_scan_tags)

        summary = {
            "roles": {role: {"uid": ROLE_UIDS[role], "gid": ROLE_GIDS[role],
                             "read_write_denials": 6}
                      for role in ROLE_NAMES},
            "boundary_denials": boundary_checks,
            "scanner_positive_controls": prepared["buyer"]["positive_controls"] + worker_ready["positive_controls"],
            "buyer_frames": {"sent": buyer_result["sent_frames"],
                             "received": buyer_result["received_frames"]},
            "worker_frames": {"sent": worker_status["sent_frames"],
                              "received": worker_status["received_frames"]},
            "collector_frames": {"sent": seller_status["sent_frames"],
                                 "received": seller_status["received_frames"]},
            "handoff_bytes": handoff_size,
            "handoff_scan_windows": checked,
            "public_transactions": tx_count,
            "public_logs": log_count,
            "public_scan_windows": public_checked,
            "local_seller_credit_micro_usdc": credited,
            "recovery": 1,
            "wrong_reader_refusals": 1,
            "marker_matches": 0,
            "private_key_matches": 0,
        }
        print(json.dumps(summary, sort_keys=True, separators=(",", ":")))
    finally:
        # The runner is PID 1 and lacks CAP_KILL for the other UIDs. Close
        # its pipes and let the disposable PID namespace reap any live actor.
        if worker_proc is not None:
            for pipe in (worker_proc.stdin, worker_proc.stdout, worker_proc.stderr):
                if pipe is not None:
                    pipe.close()
            worker_proc.poll()
        anvil_proc.poll()
