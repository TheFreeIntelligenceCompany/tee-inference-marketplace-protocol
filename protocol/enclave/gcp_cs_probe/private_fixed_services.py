"""Fixed, single-use Google launcher and Base Sepolia operations.

This module is intended for a small helper process. It preallocates one socket
of each required family per lease, resolves the one public RPC hostname once,
and installs a permanent CPython audit hook before returning readiness. The
hook is defense in depth; the measured process policy must restrict syscalls.
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import re
import signal
import socket
import ssl
import sys
import threading
from typing import Any

from eth_utils import keccak
import qwen_worker
from qwen_link import encode
from qwen_receipt import CONTRACT

MAX_LEASES = 32
LAUNCHER_PATH = qwen_worker.LAUNCHER_PATH
FUNDING_HOST = "sepolia.base.org"
FUNDING_PORT = 443
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
MAX_RPC_RESPONSE = 4096
SERVICE_TIMEOUT = 25
_STATE_BYTES = 13 * 32
_TOKEN_RE = re.compile(rb"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z")
_HEX_32_RE = re.compile(r"[0-9a-f]{64}\Z")
_HEX_64_RE = re.compile(r"[0-9a-f]{128}\Z")


class FixedServiceError(RuntimeError):
    """Sanitized failure returned to the helper's caller."""


@contextlib.contextmanager
def _service_deadline():
    """Bound the whole operation on the dedicated helper's sole main thread."""
    def expired(_signal, _frame):
        raise TimeoutError("service deadline")

    old = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, SERVICE_TIMEOUT)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


class _Lease:
    __slots__ = ("launcher", "funding", "lock", "google_started", "google_ok", "funding_started")

    def __init__(self, launcher: socket.socket, funding: socket.socket) -> None:
        self.launcher = launcher
        self.funding = funding
        self.lock = threading.Lock()
        self.google_started = False
        self.google_ok = False
        self.funding_started = False


def _audit_policy(event: str, args: tuple[Any, ...], *, target_ip: str) -> None:
    """Deny helper socket creation escape hatches and unapproved destinations."""
    if event in {
        "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo",
        "socket.bind", "socket.listen", "socket.accept", "socket.sendto", "socket.sendmsg",
        "socket.sendmmsg", "socket.recvfrom", "socket.recvmsg", "socket.recvmmsg",
        "socket.socketpair",
    }:
        raise PermissionError("fixed service network policy")
    if event == "socket.__new__":
        # Audit arguments are (socket_object, family, type, protocol).
        if len(args) < 3:
            raise PermissionError("fixed service network policy")
        family, kind = args[1], args[2]
        if family not in (socket.AF_INET, socket.AF_UNIX) or kind & 0xF != socket.SOCK_STREAM:
            raise PermissionError("fixed service network policy")
    elif event == "socket.connect":
        if len(args) < 2:
            raise PermissionError("fixed service network policy")
        sock = args[0]
        address = args[1]
        if (getattr(sock, "family", None) == socket.AF_UNIX
                and type(address) is str and address == LAUNCHER_PATH):
            return
        if (getattr(sock, "family", None) == socket.AF_INET
                and type(address) is tuple and len(address) == 2
                and address[0] == target_ip and type(address[1]) is int
                and address[1] == FUNDING_PORT):
            return
        raise PermissionError("fixed service network policy")
    elif event in {"socket.connect_ex", "socket.getfqdn"}:
        raise PermissionError("fixed service network policy")


def _strict_json(raw: bytes) -> Any:
    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = value
        return result

    def reject_constant(_value: str) -> None:
        raise ValueError("invalid JSON constant")

    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique_pairs,
                      parse_constant=reject_constant)


def _validate_google_result(value: Any) -> dict[str, str]:
    if type(value) is not dict or set(value) != {"token", "public_key", "signature"}:
        raise ValueError("invalid launcher proof")
    token, public_key, signature = value["token"], value["public_key"], value["signature"]
    if type(token) is not str:
        raise ValueError("invalid launcher proof")
    try:
        token_bytes = token.encode("ascii", "strict")
    except UnicodeError:
        raise ValueError("invalid launcher proof") from None
    if not 0 < len(token_bytes) <= 65536 or not _TOKEN_RE.fullmatch(token_bytes):
        raise ValueError("invalid launcher proof")
    if (type(public_key) is not str or not _HEX_32_RE.fullmatch(public_key)
            or type(signature) is not str or not _HEX_64_RE.fullmatch(signature)):
        raise ValueError("invalid launcher proof")
    return {"token": token, "public_key": public_key, "signature": signature}


def prepare_services() -> "FixedServices":
    """Resolve fixed RPC, preload TLS, preallocate sockets, then lock audit policy."""
    leases: list[_Lease] = []
    pending: list[socket.socket] = []
    try:
        results = socket.getaddrinfo(
            FUNDING_HOST, FUNDING_PORT, family=socket.AF_INET,
            type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
        )
        candidates: list[str] = []
        for family, kind, proto, _canonname, sockaddr in results:
            if family != socket.AF_INET or kind != socket.SOCK_STREAM or proto not in (0, socket.IPPROTO_TCP):
                continue
            if type(sockaddr) not in (tuple, list) or len(sockaddr) < 2:
                continue
            try:
                parsed = ipaddress.ip_address(sockaddr[0])
            except ValueError:
                continue
            if parsed.version == 4 and parsed.is_global and not parsed.is_multicast and str(parsed) not in candidates:
                candidates.append(str(parsed))
        if not candidates:
            raise ValueError("fixed RPC has no approved IPv4 address")
        target_ip = candidates[0]
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=CA_BUNDLE)
        if context.verify_mode != ssl.CERT_REQUIRED or context.check_hostname is not True:
            raise ValueError("TLS verification is unavailable")
        # Load worker imports and OpenSSL state before the permanent audit hook
        # and before the parent installs the helper's syscall policy.
        for _ in range(MAX_LEASES):
            launcher = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            pending.append(launcher)
            funding = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            pending.append(funding)
            launcher.settimeout(20)
            funding.settimeout(15)
            leases.append(_Lease(launcher, funding))
            pending.clear()
        services = FixedServices(tuple(leases), target_ip, context)
        sys.addaudithook(lambda event, args: _audit_policy(event, args, target_ip=target_ip))
        # An existing hook can silently suppress sys.addaudithook(). Check
        # both directions without issuing a real connection.
        sys.audit("socket.connect", leases[0].funding, (target_ip, FUNDING_PORT))
        try:
            sys.audit("socket.connect", leases[0].funding, (target_ip, 0))
        except PermissionError:
            return services
        raise ValueError("missing fixed endpoint policy")
    except BaseException:
        for sock in pending:
            try:
                sock.close()
            except BaseException:
                pass
        for lease in leases:
            for sock in (lease.launcher, lease.funding):
                try:
                    sock.close()
                except BaseException:
                    pass
        raise FixedServiceError("fixed services unavailable") from None


class FixedServices:
    """Preallocated, single-use operations for a fixed set of helper leases."""

    __slots__ = ("_leases", "_target_ip", "_context")

    def __init__(self, leases: tuple[_Lease, ...], target_ip: str, context: ssl.SSLContext) -> None:
        self._leases = leases
        self._target_ip = target_ip
        self._context = context

    @property
    def sockets(self) -> tuple[socket.socket, ...]:
        """Return the 64 preallocated sockets for the helper syscall policy."""
        return tuple(sock for lease in self._leases
                     for sock in (lease.launcher, lease.funding))

    def _lease(self, lease: int) -> _Lease:
        if type(lease) is not int or not 0 <= lease < MAX_LEASES:
            raise FixedServiceError("invalid fixed service request")
        return self._leases[lease]

    def google(self, lease: int, challenge: bytes) -> dict[str, str]:
        if type(challenge) is not bytes or len(challenge) != 32:
            raise FixedServiceError("invalid fixed service request")
        slot = self._lease(lease)
        with slot.lock:
            if slot.google_started:
                raise FixedServiceError("fixed service unavailable")
            slot.google_started = True
            try:
                with _service_deadline():
                    proof = qwen_worker.google(challenge, launcher_socket=slot.launcher)
                canonical = _validate_google_result(proof)
                slot.google_ok = True
                return canonical
            except BaseException:
                try:
                    slot.launcher.close()
                except BaseException:
                    pass
                raise FixedServiceError("fixed service unavailable") from None

    def funding(self, lease: int, channel: bytes) -> bytes:
        if type(channel) is not bytes or len(channel) != 32:
            raise FixedServiceError("invalid fixed service request")
        slot = self._lease(lease)
        with slot.lock:
            if not slot.google_ok or slot.funding_started:
                raise FixedServiceError("fixed service unavailable")
            slot.funding_started = True
            try:
                with _service_deadline():
                    result = self._read_channel_state(slot.funding, channel)
                if type(result) is not bytes or len(result) != _STATE_BYTES:
                    raise ValueError("invalid channel response")
                return result
            except BaseException:
                slot.funding.close()
                raise FixedServiceError("fixed service unavailable") from None

    def _read_channel_state(self, raw_socket: socket.socket, channel: bytes) -> bytes:
        selector = keccak(text="state(bytes32)")[:4]
        data = "0x" + selector.hex() + channel.hex()
        body = encode({
            "jsonrpc": "2.0", "id": 1, "method": "eth_call",
            "params": [{"to": CONTRACT, "data": data}, "latest"],
        })
        tls_socket: ssl.SSLSocket | None = None
        response: http.client.HTTPResponse | None = None
        try:
            raw_socket.connect((self._target_ip, FUNDING_PORT))
            tls_socket = self._context.wrap_socket(raw_socket, server_hostname=FUNDING_HOST)
            request = (
                b"POST / HTTP/1.1\r\n"
                + f"Host: {FUNDING_HOST}\r\n".encode("ascii")
                + b"Content-Type: application/json\r\n"
                + b"Accept: application/json\r\n"
                + b"Connection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
            tls_socket.sendall(request)
            response = http.client.HTTPResponse(tls_socket)
            response.begin()
            raw = response.read(MAX_RPC_RESPONSE + 1)
            if response.status != 200 or len(raw) > MAX_RPC_RESPONSE:
                raise ValueError("invalid channel response")
            content_lengths = response.msg.get_all("Content-Length", [])
            if content_lengths:
                if len(content_lengths) != 1 or content_lengths[0] != str(len(raw)):
                    raise ValueError("invalid channel response")
            content_types = response.msg.get_all("Content-Type", [])
            if len(content_types) != 1 or content_types[0].lower() != "application/json":
                raise ValueError("invalid channel response")
            if response.msg.get("Content-Encoding") is not None:
                raise ValueError("invalid channel response")
            reply = _strict_json(raw)
            if (type(reply) is not dict or set(reply) != {"jsonrpc", "id", "result"}
                    or reply["jsonrpc"] != "2.0" or type(reply["id"]) is not int
                    or reply["id"] != 1 or type(reply["result"]) is not str
                    or not re.fullmatch(r"0x[0-9a-f]{832}\Z", reply["result"])):
                raise ValueError("invalid channel response")
            result = bytes.fromhex(reply["result"][2:])
            if len(result) != _STATE_BYTES:
                raise ValueError("invalid channel response")
            return result
        finally:
            if response is not None:
                response.close()
            if tls_socket is not None:
                tls_socket.close()
            else:
                raw_socket.close()
