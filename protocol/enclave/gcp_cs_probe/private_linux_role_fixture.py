"""Test-only subprocess actors for the opt-in Linux role-isolation proof."""

from __future__ import annotations

import base64
import contextlib
from contextlib import closing, contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import sys
import threading
import time
from typing import Any


def _stop() -> None:
    line = None
    error = sys.exception()
    if error is not None:
        tb = error.__traceback__
        while tb is not None:
            if Path(tb.tb_frame.f_code.co_filename).resolve() == Path(__file__).resolve():
                line = tb.tb_lineno
            tb = tb.tb_next
    if line is None:
        frame = sys._getframe(1)
        while frame is not None:
            if Path(frame.f_code.co_filename).resolve() == Path(__file__).resolve():
                line = frame.f_lineno
                break
            frame = frame.f_back
    if type(line) is not int or not 1 <= line <= 9999:
        line = 1
    sys.stderr.write(f"role-error-{line}\n")
    sys.stderr.flush()
    raise SystemExit(1)


def _json_line(value: dict[str, Any]) -> None:
    sys.stdout.buffer.write(json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n")
    sys.stdout.buffer.flush()


def _read_json_line(stream) -> dict[str, Any]:
    raw = stream.readline(65537)
    if not raw or len(raw) > 65536 or not raw.endswith(b"\n"):
        _stop()
    try:
        value = json.loads(raw)
    except Exception:
        _stop()
    if not isinstance(value, dict):
        _stop()
    return value


def _write_new(path: Path, raw: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as out:
        if out.write(raw) != len(raw):
            _stop()
        out.flush()
        os.fsync(out.fileno())


def _read_secret(path: Path, expected_size: int = 32) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as src:
        info = os.fstat(src.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size != expected_size):
            _stop()
        raw = src.read(expected_size + 1)
    if len(raw) != expected_size:
        _stop()
    return raw


def _home(role: str) -> Path:
    raw = os.environ.get("HOME", "")
    path = Path(raw)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_gid != os.getgid() or stat.S_IMODE(info.st_mode) != 0o700
            or path.name != role):
        _stop()
    return path


def _marker_forms(marker: str) -> tuple[bytes, ...]:
    if not isinstance(marker, str) or not re.fullmatch(r"[0-9a-f]{32}", marker):
        _stop()
    ascii_marker = marker.encode("ascii")
    raw_marker = bytes.fromhex(marker)
    values = {
        ascii_marker,
        ascii_marker.upper(),
        ascii_marker.hex().encode("ascii"),
        ascii_marker.hex().upper().encode("ascii"),
        raw_marker,
        raw_marker.hex().encode("ascii"),
        raw_marker.hex().upper().encode("ascii"),
    }
    for value in (ascii_marker, raw_marker):
        for alphabet in (base64.b64encode, base64.urlsafe_b64encode):
            encoded = alphabet(value)
            values.add(encoded)
            values.add(encoded.rstrip(b"="))
    return tuple(sorted(values, key=lambda item: (len(item), item)))


def fingerprints(marker: str) -> list[dict[str, Any]]:
    return _fingerprint_values(_marker_forms(marker))


def _secret_fingerprints(raw: bytes) -> list[dict[str, Any]]:
    forms = {raw, raw.hex().encode("ascii"), raw.hex().upper().encode("ascii")}
    for alphabet in (base64.b64encode, base64.urlsafe_b64encode):
        encoded = alphabet(raw)
        forms.add(encoded)
        forms.add(encoded.rstrip(b"="))
    return _fingerprint_values(forms)


def _fingerprint_values(values) -> list[dict[str, Any]]:
    return [{"length": len(value), "sha256": hashlib.sha256(value).hexdigest()}
            for value in sorted({value for value in values if 1 <= len(value) <= 256},
                                key=lambda item: (len(item), item))]


def _scan(chunks: list[bytes], tags: list[dict[str, Any]]) -> tuple[int, int]:
    joined = b""
    try:
        if (not isinstance(chunks, list) or any(not isinstance(chunk, bytes) for chunk in chunks)
                or not isinstance(tags, list) or not tags):
            _stop()
        if any(not isinstance(item, dict) or set(item) != {"length", "sha256"}
               or type(item["length"]) is not int or not 1 <= item["length"] <= 256
               or not isinstance(item["sha256"], str)
               or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) for item in tags):
            _stop()
        if sum(map(len, chunks)) > 8 * 1024 * 1024:
            _stop()
        joined = b"".join(chunks)
        grouped: dict[int, set[bytes]] = {}
        for item in tags:
            grouped.setdefault(item["length"], set()).add(bytes.fromhex(item["sha256"]))
        checked = matches = 0
        for length, expected in grouped.items():
            if len(joined) < length:
                continue
            checked += len(joined) - length + 1
            for index in range(len(joined) - length + 1):
                if hashlib.sha256(joined[index:index + length]).digest() in expected:
                    matches += 1
        return checked, matches
    finally:
        joined = b""
        if isinstance(chunks, list):
            chunks.clear()


def _positive_control(marker: str) -> int:
    tags = fingerprints(marker)
    forms = _marker_forms(marker)
    from private_transport import encode
    for form in forms:
        split = max(1, len(form) // 2)
        _, found = _scan([b"prefix" + form[:split], form[split:] + b"suffix"], tags)
        if found == 0:
            _stop()
        try:
            left, right = form[:split].decode("ascii"), form[split:].decode("ascii")
        except UnicodeDecodeError:
            continue
        packets = []
        for value in (left, right):
            body = encode({"delta": value})
            packets.append(len(body).to_bytes(4, "big") + body)
        capture = {"sent": packets, "received": [b"\x00\x00\x00\x0c{\"ok\":\"ack\"}"]}
        if _scan_capture(capture, tags)["matches"] == 0:
            _stop()
    return len(forms)


def _scan_home(home: Path, tags: list[dict[str, Any]],
               own_key_tags: dict[str, list[dict[str, Any]]] | None = None) -> tuple[int, int, int]:
    if home.is_symlink() or not home.is_dir():
        _stop()
    checked = matches = files = 0
    entries = sorted(home.rglob("*"))
    for path in entries:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            _stop()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_size > 8 * 1024 * 1024:
            _stop()
        raw_name = path.name.encode("utf-8", "strict")
        relative = path.relative_to(home).as_posix()
        omitted = {(item["length"], item["sha256"])
                   for item in (own_key_tags or {}).get(relative, [])}
        file_tags = [item for item in tags if (item["length"], item["sha256"]) not in omitted]
        raw = _read_bounded(path, info.st_size)
        try:
            count, found = _scan([raw_name, raw], file_tags)
        finally:
            raw = b""
        checked += count
        matches += found
        files += 1
    if files == 0:
        _stop()
    return files, checked, matches


def _read_bounded(path: Path, size: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as src:
        info = os.fstat(src.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != size or size > 8 * 1024 * 1024:
            _stop()
        raw = src.read(size + 1)
    if len(raw) != size:
        _stop()
    return raw


def _check_boundaries(role: str, config: dict[str, Any]) -> int:
    roles = config["roles"]
    own = _home(role)
    expected = roles[role]
    status = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith(("CapEff:", "CapPrm:", "NoNewPrivs:")):
            name, value = line.split(":", 1)
            status[name] = int(value.strip(), 16 if name.startswith("Cap") else 10)
    if (os.getuid() != expected["uid"] or os.getgid() != expected["gid"]
            or os.getgroups() != [] or status.get("CapEff") != 0 or status.get("CapPrm") != 0
            or status.get("NoNewPrivs") != 1):
        _stop()
    own_probe = own / "role-probe"
    _read_bounded(own_probe, 32)
    own_write = own / "self-write-probe"
    _write_new(own_write, b"role-access-positive-control")
    if _read_bounded(own_write, len(b"role-access-positive-control")) != b"role-access-positive-control":
        _stop()
    own_write.unlink()
    checks = 0
    for other, details in roles.items():
        if other == role:
            continue
        target = Path(details["home"])
        info = target.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != details["uid"]
                or info.st_gid != details["gid"] or stat.S_IMODE(info.st_mode) != 0o700):
            _stop()
        try:
            os.open(target / "role-probe", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except PermissionError as exc:
            if exc.errno != 13:
                _stop()
        else:
            _stop()
        checks += 1
        try:
            fd = os.open(target / f"write-probe-{role}",
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except PermissionError as exc:
            if exc.errno != 13:
                _stop()
        else:
            os.close(fd)
            _stop()
        checks += 1
    if os.getgroups() != []:
        _stop()
    return checks


def _load_config(path: str) -> dict[str, Any]:
    config_path = Path(path)
    info = config_path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o222 or info.st_size > 65536):
        _stop()
    raw = _read_bounded(config_path, info.st_size)
    try:
        config = json.loads(raw)
    except Exception:
        _stop()
    if not isinstance(config, dict):
        _stop()
    rpc = config.get("rpc")
    if not isinstance(rpc, str) or not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", rpc):
        _stop()
    root = Path(config.get("protocol_root", ""))
    if root.is_symlink() or root.resolve() != Path(__file__).resolve().parents[2]:
        _stop()
    scan = config.get("scan_tags")
    if (not isinstance(scan, dict) or not isinstance(scan.get("all_markers"), list)
            or not scan["all_markers"] or not isinstance(scan.get("foreign_secrets"), dict)):
        _stop()
    for role in ("buyer", "worker", "seller", "keeper"):
        if not isinstance(scan.get(role), list) or not scan[role]:
            _stop()
        _scan([b""], scan[role])
    _scan([b""], scan["all_markers"])
    return config


def _prepare(role: str, home: Path) -> dict[str, Any]:
    if role not in {"buyer", "worker", "seller", "keeper"} or home.exists() or home.is_symlink():
        _stop()
    home.mkdir(mode=0o700)
    os.chmod(home, 0o700)
    if stat.S_IMODE(home.stat().st_mode) != 0o700 or home.stat().st_uid != os.getuid():
        _stop()
    _write_new(home / "role-probe", secrets.token_bytes(32))
    record: dict[str, Any] = {"role": role, "uid": os.getuid(), "gid": os.getgid(),
                              "address": None, "secret_tags": [], "secret_tags_by_file": {},
                              "marker_tags": [],
                              "positive_controls": 0}
    from coincurve import PrivateKey
    from nacl.public import PrivateKey as ReaderKey
    from timp.wire import address_from_privkey
    def save_key(name: str, raw: bytes) -> None:
        _write_new(home / name, raw)
        tags = _secret_fingerprints(raw)
        record["secret_tags"].extend(tags)
        record["secret_tags_by_file"][name] = tags
    if role == "buyer":
        key = PrivateKey()
        reader = ReaderKey.generate()
        save_key("buyer.key", key.secret)
        save_key("reader.key", bytes(reader))
        marker = secrets.token_hex(16)
        _write_new(home / "input.token", marker.encode("ascii"))
        record["address"] = address_from_privkey(key)
        record["marker_tags"] = fingerprints(marker)
        record["positive_controls"] = _positive_control(marker)
    elif role == "worker":
        meter, signer = PrivateKey(), PrivateKey()
        box = ReaderKey.generate()
        save_key("meter.key", meter.secret)
        save_key("signer.key", signer.secret)
        save_key("worker-box.key", bytes(box))
        record["meter"] = address_from_privkey(meter)
        record["signer"] = address_from_privkey(signer)
        _write_worker_tls(home, record)
    elif role == "seller":
        key = PrivateKey()
        save_key("seller.key", key.secret)
        record["address"] = address_from_privkey(key)
    else:
        key = PrivateKey()
        keeper_dir = home / "keeper-private"
        keeper_dir.mkdir(mode=0o700)
        save_key("keeper-private/key", key.secret)
        record["address"] = address_from_privkey(key)
    return record


def _write_worker_tls(home: Path, record: dict[str, Any]) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from datetime import datetime, timedelta, timezone
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "timp-local.invalid")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=30)).sign(key, hashes.SHA256()))
    key_raw = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    cert_raw = cert.public_bytes(serialization.Encoding.PEM)
    _write_new(home / "tls-key.pem", key_raw)
    _write_new(home / "tls-cert.pem", cert_raw)
    private_der = key.private_bytes(serialization.Encoding.DER,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
    tags = _secret_fingerprints(private_der)
    record["secret_tags"].extend(tags)
    record["secret_tags_by_file"]["tls-key.pem"] = tags
    record["tls_sha256"] = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


@contextmanager
def _tls_connect(port: int):
    from private_transport import client_context
    with closing(socket.create_connection(("127.0.0.1", port), timeout=10)) as sock:
        with client_context().wrap_socket(sock, server_hostname="timp-local.invalid") as peer:
            peer.settimeout(30)
            yield peer


def _patch_chain(config: dict[str, Any]) -> Any:
    from web3 import Web3
    import requests
    import private_receipt
    import private_client
    import private_relay
    import private_funding
    import qwen_chain
    session = requests.Session()
    session.trust_env = False
    rpc = Web3(Web3.HTTPProvider(config["rpc"], request_kwargs={"timeout": 10}, session=session))
    if not rpc.is_connected() or int(rpc.eth.chain_id) != config["chain_id"]:
        _stop()
    contract = rpc.eth.contract(address=config["contract"], abi=private_relay.DELIVERY_CHANNEL_ABI)
    qwen_chain.RPC_URL = config["rpc"]
    qwen_chain._deployment = lambda: (config["contract"], config["token"])
    private_receipt.CONTRACT = config["contract"]
    private_receipt.SELLER = config["seller"]
    private_funding.CONTRACT = config["contract"]
    private_funding.SELLER = config["seller"]
    private_client.CONTRACT = config["contract"]
    private_client.SELLER = config["seller"]
    private_relay.DELIVERY_CHANNEL_ADDRESS = config["contract"]
    private_relay.TEST_USDC_ADDRESS = config["token"]
    private_relay.RPC_URL = config["rpc"]
    private_relay.CHAIN_ID = config["chain_id"]
    private_relay.SELLER = config["seller"]
    private_relay._connect = lambda: (rpc, contract)
    return rpc


def _prepare_runtime(config: dict[str, Any]) -> str:
    import private_release
    plan = private_release.release_plan()
    runtime = plan.get("expected_runtime")
    if not isinstance(runtime, str) or runtime != config["runtime"]:
        _stop()
    return runtime


def _capture_transport(modules: tuple[Any, ...]) -> dict[str, list[bytes]]:
    import private_transport
    frames = {"sent": [], "received": []}
    original_send, original_receive = private_transport.send, private_transport.receive
    def send(stream, obj):
        raw = private_transport.encode(obj)
        frames["sent"].append(len(raw).to_bytes(4, "big") + raw)
        return original_send(stream, obj)
    def receive(stream, limit=private_transport.MAX_FRAME):
        obj = original_receive(stream, limit)
        raw = private_transport.encode(obj)
        frames["received"].append(len(raw).to_bytes(4, "big") + raw)
        return obj
    private_transport.send, private_transport.receive = send, receive
    for module in modules:
        if hasattr(module, "send"):
            module.send = send
        if hasattr(module, "receive"):
            module.receive = receive
    return frames


def _assert_tags_absent(chunks: list[bytes], tags: list[dict[str, Any]]) -> tuple[int, int]:
    present = bool(chunks and any(chunks))
    checked, matches = _scan(chunks, tags)
    if not present or matches:
        _stop()
    return checked, matches


def _frame_text(packet: bytes) -> tuple[list[bytes], list[bytes]]:
    if not isinstance(packet, bytes) or len(packet) < 5:
        _stop()
    size = int.from_bytes(packet[:4], "big")
    raw = packet[4:]
    if size != len(raw) or size > 3 * 1024 * 1024:
        _stop()
    try:
        value = json.loads(raw)
        from private_transport import encode
        if type(value) is not dict or encode(value) != raw:
            _stop()
    except Exception:
        _stop()
    keys: list[bytes] = []
    values: list[bytes] = []
    def walk(item):
        if isinstance(item, str):
            values.append(item.encode("utf-8", "strict"))
        elif isinstance(item, dict):
            for key, child in item.items():
                if isinstance(key, str):
                    keys.append(key.encode("utf-8", "strict"))
                walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)
    walk(value)
    return ([item for item in keys if item], [item for item in values if item])


def _scan_capture(capture: dict[str, list[bytes]], tags: list[dict[str, Any]]):
    sent, received = capture.get("sent"), capture.get("received")
    if not sent or not received or not any(sent) or not any(received):
        _stop()
    sent_count, received_count = len(sent), len(received)
    sent_keys: list[bytes] = []
    sent_values: list[bytes] = []
    recv_keys: list[bytes] = []
    recv_values: list[bytes] = []
    for packet in sent:
        keys, values = _frame_text(packet)
        sent_keys.extend(keys)
        sent_values.extend(values)
    for packet in received:
        keys, values = _frame_text(packet)
        recv_keys.extend(keys)
        recv_values.extend(values)
    # The first seller pull has a key and an empty list. Its full frame and
    # the key remain under inspection even though it has no string values.
    initial_pull = b'{"pull":[]}'
    pull_only = sent == [len(initial_pull).to_bytes(4, "big") + initial_pull]
    if (not sent_values and not pull_only) or not recv_values:
        _stop()
    sent_checked = sent_matches = recv_checked = recv_matches = 0
    for source in (sent, sent_keys, sent_values):
        checked, matches = _scan(source.copy(), tags)
        sent_checked += checked
        sent_matches += matches
    for source in (received, recv_keys, recv_values):
        checked, matches = _scan(source.copy(), tags)
        recv_checked += checked
        recv_matches += matches
    return {"sent_frames": sent_count, "received_frames": received_count,
            "checked": sent_checked + recv_checked, "matches": sent_matches + recv_matches}


def _assert_capture_absent(capture: dict[str, list[bytes]], tags: list[dict[str, Any]]):
    result = _scan_capture(capture, tags)
    if result["matches"]:
        _stop()
    return result


def _actor_prepare(argv: list[str]) -> None:
    role, home_raw = argv
    result = _prepare(role, Path(home_raw))
    _json_line(result)


def _actor_boundaries(argv: list[str]) -> None:
    role, config_path = argv
    config = _load_config(config_path)
    checks = _check_boundaries(role, config)
    _json_line({"role": role, "uid": os.getuid(), "gid": os.getgid(), "checks": checks})


def _actor_buy(argv: list[str]) -> None:
    config = _load_config(argv[0])
    home = _home("buyer")
    _check_boundaries("buyer", config)
    _patch_chain(config)
    import private_client
    import qwen_link
    from coincurve import PrivateKey
    from nacl.public import PrivateKey as ReaderKey
    from private_receipt import Session
    from timp.wire import address_from_privkey

    key = PrivateKey(_read_secret(home / "buyer.key"))
    reader = ReaderKey(_read_secret(home / "reader.key"))
    marker = _read_bounded(home / "input.token", 32).decode("ascii")
    marker_tags = fingerprints(marker)
    frames = _capture_transport((private_client,))
    archive = home / "buyer-archive"
    archive.mkdir(mode=0o700)
    if archive.stat().st_uid != os.getuid() or stat.S_IMODE(archive.stat().st_mode) != 0o700:
        _stop()
    completion_digest_path = home / "expected-content.sha256"
    if completion_digest_path.exists():
        _stop()
    def local_connect():
        return _tls_connect(config["buyer_port"])

    private_client.connect = local_connect
    runtime = _prepare_runtime(config)
    claims = {"swversion": ["261200"], "submods": {
        "nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT", "gpus": [{
            "hwmodel": "GCP_NVIDIA_H100", "ueid": "0x" + "17" * 20,
            "driver_version": "550.90", "vbios_version": "96.00.00.00.01",
        }]},
        "gce": {"instance_name": "synthetic-worker", "instance_id": "123456789"},
    }}
    # Synthetic local role-transfer fixture only; no Google-signed evidence.
    private_client.verify.verify_google_token = lambda *_a, **_kw: claims
    private_client._verified_claims = lambda *_a, **_kw: claims
    private_client.verify.fetch_google_jwks = lambda *_a, **_kw: {"keys": []}
    private_client.appraise_private = lambda bundle, *a, **k: qwen_link.session(bundle, session_factory=Session)
    chat = {"messages": [{"role": "user", "content": "Repeat only this private test token: " + marker}],
            "tools": []}
    chain = __import__("qwen_chain").Chain(key, config["seller"])
    try:
        with private_client.connect() as peer:
            approved = private_client.prove(peer, runtime, 128)
            result, envelope = private_client.purchase(
                peer, approved, chat, chain, key, reader, archive,
            )
    except Exception:
        _stop()
    content = result.get("content") if isinstance(result, dict) else None
    if not isinstance(content, str) or not re.fullmatch(r"[0-9a-f]{32}", content):
        _stop()
    try:
        (home / "input.token").unlink()
    except Exception:
        _stop()
    expected = hashlib.sha256(content.encode("ascii")).hexdigest().encode("ascii")
    _write_new(completion_digest_path, expected)
    output_tags = fingerprints(content)
    frame_summary = _assert_capture_absent(frames, marker_tags + output_tags)
    if chain.open_tx is None or envelope.channel == b"\x00" * 32:
        _stop()
    private_files, file_checks, file_matches = _scan_home(
        home, config["scan_tags"]["buyer"], config["role_secret_tags_by_file"]["buyer"]
    )
    if file_matches:
        _stop()
    _json_line({
        "role": "buyer", "uid": os.getuid(), "address": address_from_privkey(key),
        "channel": envelope.channel.hex(), "job": envelope.receipt.job.hex(),
        "open_tx": chain.open_tx, "input_tags": marker_tags, "output_tags": output_tags,
        "secret_tags": config["role_secret_tags"]["buyer"],
        "sent_frames": frame_summary["sent_frames"],
        "received_frames": frame_summary["received_frames"],
        "frame_checked": frame_summary["checked"], "frame_matches": frame_summary["matches"],
        "files": private_files, "file_checked": file_checks, "file_matches": file_matches,
    })


def _worker_main(config: dict[str, Any], home: Path, ready: bool = True) -> None:
    _check_boundaries("worker", config)
    rpc = _patch_chain(config)
    import private_relay
    import private_receipt
    import private_funding
    import private_worker
    import private_transport
    import private_trial
    import qwen_buyer
    import qwen_link
    from coincurve import PrivateKey
    from nacl.public import PrivateKey as ReaderKey
    from private_attestation import bound_settings
    from private_receipt import Session
    from private_transport import PRIVATE_TRANSPORT_VERSION, encrypt_delta, open_private_order
    from timp.wire import address_from_privkey, envelope_to_dict
    from timp.recovery import ERC20_ABI

    meter_key = PrivateKey(_read_secret(home / "meter.key"))
    signer_key = PrivateKey(_read_secret(home / "signer.key"))
    box_key = ReaderKey(_read_secret(home / "worker-box.key"))
    marker = secrets.token_hex(16)
    out_tags = fingerprints(marker)
    positive_controls = _positive_control(marker)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", config["buyer_port"]))
    listener.listen(1)
    listener.settimeout(45)
    collector_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    collector_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    collector_listener.bind(("127.0.0.1", config["collector_port"]))
    collector_listener.listen(1)
    collector_listener.settimeout(60)
    import ssl
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.num_tickets = 0
    tls.load_cert_chain(str(home / "tls-cert.pem"), str(home / "tls-key.pem"))
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    cert_der = x509.load_pem_x509_certificate(
        _read_bounded(home / "tls-cert.pem", (home / "tls-cert.pem").stat().st_size)
    ).public_bytes(serialization.Encoding.DER)
    generation = ("01" + "00" * 7) + os.urandom(24).hex()
    settings = bound_settings(private_client_profile(128), cert_der, generation)
    runtime = _prepare_runtime(config)
    delivery_contract = rpc.eth.contract(
        address=config["contract"], abi=private_relay.DELIVERY_CHANNEL_ABI,
    )
    token_contract = rpc.eth.contract(address=config["token"], abi=ERC20_ABI)
    server_box = box_key
    meter = address_from_privkey(meter_key)
    signer = address_from_privkey(signer_key)
    from private_worker import DeliveryQueue
    delivery_queue = DeliveryQueue()
    frame_capture = _capture_transport((private_trial,))
    errors: list[str] = []

    def buyer_loop():
        try:
            raw, _ = listener.accept()
            with tls.wrap_socket(raw, server_side=True) as peer:
                peer.settimeout(30)
                hello = private_transport.receive(peer, 65536)
                if (set(hello) != {"challenge", "runtime", "max_tokens", "transport"}
                        or hello["runtime"] != runtime or hello["max_tokens"] != 128
                        or hello["transport"] != PRIVATE_TRANSPORT_VERSION):
                    _stop()
                challenge = bytes.fromhex(hello["challenge"])
                proof = {"identity": qwen_link.identity(
                    challenge, runtime, qwen_buyer.MODEL, settings, bytes(server_box.public_key).hex(),
                    meter, signer,
                ), "gpu": {}, "google": {"token": "synthetic-local-token"}}
                execution = qwen_link.session(proof, session_factory=Session)
                private_transport.send(peer, proof)
                public_request = private_transport.receive(peer, private_funding.MAX_FUNDING_REQUEST_BYTES)
                approved_public = private_funding.validate_funding(public_request, meter)
                if qwen_link.encode(public_request) != qwen_link.encode(approved_public):
                    _stop()
                channel = bytes.fromhex(approved_public["funding"])
                raw_state = delivery_contract.functions.state(channel).call()
                from eth_abi import encode as abi_encode
                state_bytes = abi_encode(
                    ["(address,address,bytes32,uint64,uint32[4],uint8)", "address",
                     "uint128", "uint128", "bool"], raw_state,
                )
                private_worker.check_funding(
                    state_bytes, approved_public["terms"], approved_public["buyer"],
                )
                if (int(token_contract.functions.balanceOf(config["contract"]).call())
                        != private_receipt.DEPOSIT):
                    _stop()
                proof_ref = qwen_link.digest(b"proof", proof)
                if execution.attestation_ref != proof_ref:
                    _stop()
                acknowledgment = private_funding.sign_funding_ack(
                    approved_public, proof_ref, signer_key,
                )
                private_funding.verify_funding_ack(
                    acknowledgment, approved_public, proof_ref, signer,
                )
                private_transport.send(peer, acknowledgment)
                sealed_request = private_transport.receive(peer, private_transport.PRIVATE_ORDER_FRAME_LIMIT)
                if type(sealed_request) is not dict or set(sealed_request) != {"sealed"}:
                    _stop()
                payload = open_private_order(sealed_request, server_box)
                if qwen_link.encode(private_funding.funding_request(payload)) != qwen_link.encode(approved_public):
                    _stop()
                input_text = payload["chat"]["messages"][-1]["content"]
                tokens = re.findall(r"[0-9a-f]{32}", input_text)
                if len(tokens) != 1:
                    _stop()
                in_tags = fingerprints(tokens[0])
                def generate(chat):
                    if (chat != payload["chat"] or marker in input_text
                            or not isinstance(chat, dict) or chat.get("tools") != []):
                        _stop()
                    return {"content": marker, "finish_reason": "stop",
                            "tool_calls": None,
                            "usage": {"uncached": 20, "cached": 0, "visible": 2, "reasoning": 0}}
                terms = private_receipt.terms_from_dict(payload["terms"])
                voucher = private_receipt.voucher_from_dict(payload["voucher"])
                def engine(chat):
                    text = generate(chat)
                    # The private protocol streams the same synthetic output,
                    # encrypted to the buyer reader before TLS transport.
                    private_transport.send(
                        peer, encrypt_delta(voucher.job, 0, marker, terms.reader, signer_key)
                    )
                    return text
                envelope = execution.execute(payload, meter_key, signer_key, engine)
                delivery_queue.put({"envelope": envelope_to_dict(envelope),
                                    "buyer": payload["buyer"], "meter": meter})
                private_transport.send(peer, {"envelope": envelope_to_dict(envelope)})
                return in_tags
        except BaseException:
            errors.append("buyer-channel-failed")
            return []
        finally:
            try:
                listener.close()
            except OSError:
                pass

    # The buyer service runs in this process while a separate thread accepts
    # the seller's single durable collector pull.
    buyer_result: list[list[dict[str, Any]]] = []
    def buyer_thread():
        buyer_result.append(buyer_loop())
    worker_thread = threading.Thread(target=buyer_thread, name="synthetic-worker-buyer", daemon=True)
    worker_thread.start()
    collector_result: list[int] = []
    def collector_loop():
        try:
            raw, _ = collector_listener.accept()
            with tls.wrap_socket(raw, server_side=True) as peer:
                peer.settimeout(30)
                request = private_transport.receive(peer, 8192)
                if set(request) != {"pull"}:
                    _stop()
                private_transport.send(peer, {"record": delivery_queue.next(request["pull"], timeout=20)})
                collector_result.append(1)
        except BaseException:
            errors.append("collector-channel-failed")
        finally:
            try:
                collector_listener.close()
            except OSError:
                pass
    collect_thread = threading.Thread(target=collector_loop, name="synthetic-worker-collector", daemon=True)
    collect_thread.start()
    if ready:
        _json_line({"role": "worker", "uid": os.getuid(), "meter": meter,
                    "signer": signer, "output_tags": out_tags,
                    "positive_controls": positive_controls})
    worker_thread.join(timeout=60)
    collect_thread.join(timeout=60)
    if worker_thread.is_alive() or collect_thread.is_alive() or errors or not collector_result:
        _stop()
    input_tags = buyer_result[0] if buyer_result else []
    if not input_tags:
        _stop()
    tags = input_tags + out_tags + config["scan_tags"]["worker"]
    frame_summary = _assert_capture_absent(frame_capture, tags)
    files, file_checked, file_matches = _scan_home(
        home, config["scan_tags"]["worker"] + input_tags + out_tags,
        config["role_secret_tags_by_file"]["worker"],
    )
    if file_matches:
        _stop()
    _json_line({"role": "worker", "uid": os.getuid(), "input_tags": input_tags,
                "output_tags": out_tags,
                "sent_frames": frame_summary["sent_frames"],
                "received_frames": frame_summary["received_frames"],
                "frame_checked": frame_summary["checked"], "frame_matches": frame_summary["matches"],
                "files": files, "file_checked": file_checked, "file_matches": file_matches,
                "collector_records": len(collector_result)})


def private_client_profile(max_tokens: int) -> dict[str, Any]:
    import private_client
    return private_client.profile(max_tokens)


def _actor_seller(argv: list[str]) -> None:
    config = _load_config(argv[0])
    home = _home("seller")
    _check_boundaries("seller", config)
    _patch_chain(config)
    import private_trial
    import private_handoff
    import private_relay
    from private_transport import client_context
    from timp.wire import envelope_from_dict
    tags = config["scan_tags"]["all_markers"] + config["scan_tags"]["foreign_secrets"]["seller"]
    frames = _capture_transport((private_trial,))
    private_trial.connect = lambda: _tls_connect(config["collector_port"])
    outbox = home / "orders.json"
    report_buffer = io.StringIO()
    try:
        with contextlib.redirect_stdout(report_buffer):
            private_trial.collect(outbox, 1)
    except Exception:
        _stop()
    try:
        data = json.loads(_read_bounded(outbox, outbox.stat().st_size))
        orders = data["orders"]
        if len(orders) != 1 or orders[0]["state"] != "pending":
            _stop()
        envelope = envelope_from_dict(orders[0]["envelope"])
        raw = private_handoff.export_claim(outbox, envelope.channel, envelope.receipt.job)
    except Exception:
        _stop()
    if not raw:
        _stop()
    _assert_tags_absent([raw, report_buffer.getvalue().encode("utf-8")], tags)
    if len(frames["sent"]) != 1 or frames["sent"][0][4:] != b'{"pull":[]}':
        _stop()
    frame_summary = _assert_capture_absent(frames, tags)
    files, file_checked, file_matches = _scan_home(
        home, tags, config["role_secret_tags_by_file"]["seller"]
    )
    if file_matches:
        _stop()
    report_buffer.seek(0)
    report_buffer.truncate(0)
    sys.stderr.buffer.write(json.dumps({
        "role": "seller", "uid": os.getuid(), "files": files,
        "file_checked": file_checked, "file_matches": file_matches,
        "sent_frames": frame_summary["sent_frames"], "received_frames": frame_summary["received_frames"],
        "frame_checked": frame_summary["checked"], "frame_matches": frame_summary["matches"],
    }, sort_keys=True, separators=(",", ":")).encode() + b"\n")
    sys.stderr.buffer.flush()
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()


def _local_keeper(w3, contract, **kwargs):
    from timp.keeper import KeeperService
    kwargs["max_fee_per_gas_wei"] = 2_000_000_000
    kwargs["max_priority_fee_per_gas_wei"] = 1_000_000_000
    return KeeperService(w3, contract, **kwargs)


def _actor_keeper(argv: list[str]) -> None:
    config = _load_config(argv[0])
    home = _home("keeper")
    _check_boundaries("keeper", config)
    _patch_chain(config)
    import private_handoff
    import private_relay
    from coincurve import PrivateKey
    from timp.wire import envelope_from_dict
    raw = sys.stdin.buffer.read(96 * 1024 + 1)
    if not 0 < len(raw) <= 96 * 1024:
        _stop()
    try:
        result = private_handoff.import_claim(home / "orders.json", raw)
        if result is not True:
            _stop()
        data = json.loads(raw)
        envelope = envelope_from_dict(data["envelope"])
        key = PrivateKey(_read_secret(home / "keeper-private/key"))
        keeper_address = private_relay.address_from_privkey(key)
        if keeper_address != config["keeper"]:
            _stop()
        settled = private_relay.run_keeper(
            home / "orders.json", key_path=home / "keeper-private/key",
            expected_keeper=keeper_address, channel=envelope.channel,
            job=envelope.receipt.job, service_factory=_local_keeper,
        )
    except Exception:
        _stop()
    tags = config["scan_tags"]["all_markers"] + config["scan_tags"]["foreign_secrets"]["keeper"]
    files, file_checked, file_matches = _scan_home(
        home, tags, config["role_secret_tags_by_file"]["keeper"]
    )
    if file_matches:
        _stop()
    _json_line({"role": "keeper", "uid": os.getuid(), "files": files,
                "file_checked": file_checked, "file_matches": file_matches,
                "tx": settled["tx"], "amount": settled["amount"],
                "channel": envelope.channel.hex(), "job": envelope.receipt.job.hex(),
                "state": settled["state"]})


def _actor_recover(argv: list[str]) -> None:
    config = _load_config(argv[0])
    home = _home("buyer")
    _check_boundaries("buyer", config)
    _patch_chain(config)
    import private_client
    from nacl.exceptions import CryptoError
    from nacl.public import PrivateKey as ReaderKey
    from coincurve import PrivateKey
    from timp.wire import address_from_privkey
    key = PrivateKey(_read_secret(home / "buyer.key"))
    reader = ReaderKey(_read_secret(home / "reader.key"))
    expected = _read_bounded(home / "expected-content.sha256", 64).decode("ascii")
    archive = home / "buyer-archive"
    chain = __import__("qwen_chain").Chain(key, config["seller"])
    try:
        wrong = ReaderKey.generate()
        try:
            private_client.recover(chain, config["runtime"], 128, wrong, archive,
                                   keeper=config["keeper"], tx_hash=config["tx"], timeout=2)
        except (CryptoError, ValueError):
            wrong_rejected = True
        else:
            wrong_rejected = False
        if not wrong_rejected:
            _stop()
        recovered, envelope, public = private_client.recover(
            chain, config["runtime"], 128, reader, archive,
            keeper=config["keeper"], tx_hash=config["tx"], timeout=2,
        )
    except Exception:
        _stop()
    actual = hashlib.sha256(recovered["content"].encode("utf-8")).hexdigest()
    if (actual != expected or public["tx"] != config["tx"]
            or envelope.channel.hex() != config["channel"]
            or envelope.receipt.job.hex() != config["job"]):
        _stop()
    tags = config["scan_tags"]["all_markers"] + config["scan_tags"]["foreign_secrets"]["buyer"]
    files, checked, matches = _scan_home(
        home, tags, config["role_secret_tags_by_file"]["buyer"]
    )
    if matches:
        _stop()
    _json_line({"role": "buyer", "uid": os.getuid(), "recovered": True,
                "wrong_reader_rejected": True, "content_sha256": actual,
                "tx": public["tx"], "amount": public["amount"],
                "files": files, "file_checked": checked, "file_matches": matches,
                "content_sha256_length": len(actual)})


def main(argv: list[str] | None = None) -> None:
    args = list(sys.argv[1:] if argv is None else argv)
    os.umask(0o077)
    try:
        mode = args.pop(0)
        if mode == "prepare":
            _actor_prepare(args)
        elif mode == "boundaries":
            _actor_boundaries(args)
        elif mode == "buy":
            _actor_buy(args)
        elif mode == "worker":
            config = _load_config(args[0])
            _worker_main(config, _home("worker"))
        elif mode == "seller":
            _actor_seller(args)
        elif mode == "keeper":
            _actor_keeper(args)
        elif mode == "recover":
            _actor_recover(args)
        else:
            _stop()
    except SystemExit:
        raise
    except BaseException:
        _stop()


if __name__ == "__main__":
    main()
