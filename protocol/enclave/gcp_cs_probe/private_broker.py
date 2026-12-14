"""A single, pre-started service process with two fixed operations.

Only public 32-byte identifiers can cross from the controller. No order,
claim, model data or arbitrary request crosses this boundary. Every reply
is fixed size for the requested operation and echoes its exact request.
Changing this protocol or a service changes the measured image digest.
"""
import contextlib
import os
import select
import subprocess
import sys
import threading
import time

if __name__ == "__main__":
    sys.path.insert(0, "/opt/timp")
    sys.path.insert(1, "/opt/timp/libs")

from qwen_link import encode

_READY = b"TIMP fixed services 1\n"
_PROOF_SIZE = 66_048
_STATE_SIZE = 13 * 32
_SIZE = {b"G": _PROOF_SIZE, b"F": _STATE_SIZE}
_SLOTS = 32
_DEADLINE = 35


def _read(fd, size, *, deadline=None):
    data = bytearray()
    while len(data) < size:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise TimeoutError
        block = os.read(fd, size - len(data))
        if not block:
            raise EOFError
        data.extend(block)
    return bytes(data)


def _write(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise EOFError
        view = view[n:]


def serve(services, source, sink):
    """Read fixed-size controller requests. External replies use TLS, HTTP and JSON parsers."""
    _write(sink, _READY)
    for _ in range(2 * _SLOTS):
        try:
            request = _read(source, 34)
        except EOFError:
            return
        op, slot, identifier = request[:1], request[1], request[2:]
        if op not in _SIZE or slot >= _SLOTS:
            return
        try:
            if op == b"G":
                body = encode(services.google(slot, identifier))
            else:
                body = services.funding(slot, identifier)
                if type(body) is not bytes or len(body) != _STATE_SIZE:
                    raise ValueError
            if not 0 < len(body) <= _SIZE[op]:
                raise ValueError
        except Exception:
            # An unreachable service consumes its lease. Never return an error string.
            body = b""
        _write(sink, request + len(body).to_bytes(4, "big") + body.ljust(_SIZE[op], b"\0"))


class Broker:
    """Serialize the two controller threads. A lost frame permanently stops new use."""

    def __init__(self, process):
        self._process = process
        self._lock = threading.Lock()
        self._next = 0
        self._active = set()
        self._failed = False
        self.require_alive()
        try:
            if _read(process.stdout.fileno(), len(_READY),
                     deadline=time.monotonic()+_DEADLINE) != _READY:
                raise ValueError
        except Exception:
            raise ValueError("fixed services unavailable") from None

    def available(self):
        return not self._failed and self._next < _SLOTS and self._process.poll() is None

    def require_alive(self):
        if self._failed or self._process.poll() is not None:
            raise ValueError("fixed services unavailable")

    def _call(self, op, lease, value):
        self.require_alive()
        request = op + bytes([lease]) + value
        try:
            _write(self._process.stdin.fileno(), request)
            result = _read(self._process.stdout.fileno(), 38 + _SIZE[op],
                           deadline=time.monotonic()+_DEADLINE)
            n = int.from_bytes(result[34:38], "big")
            if result[:34] != request or n > _SIZE[op] or any(result[38+n:]):
                raise ValueError
            body = result[38:38+n]
            if n:
                if op == b"G":
                    from private_transport import decode
                    proof = decode(body)
                    if set(proof) != {"token", "public_key", "signature"}:
                        raise ValueError
                    return proof
                if n != _STATE_SIZE:
                    raise ValueError
                return body
        except Exception:
            self._failed = True
            raise ValueError("fixed service communication failed") from None
        raise ValueError("fixed service refused request")

    def google(self, challenge):
        with self._lock:
            if type(challenge) is not bytes or len(challenge) != 32 or self._next >= _SLOTS:
                raise ValueError("invalid or exhausted proof request")
            lease = self._next
            self._next += 1
            proof = self._call(b"G", lease, challenge)
            self._active.add(lease)
            return lease, proof

    def funding(self, lease, channel):
        with self._lock:
            if (type(lease) is not int or lease not in self._active
                    or type(channel) is not bytes or len(channel) != 32):
                raise ValueError("invalid funding request")
            self._active.remove(lease)
            return self._call(b"F", lease, channel)


@contextlib.contextmanager
def launch():
    process = subprocess.Popen(
        [sys.executable, "-I", "-B", "-u", "/opt/timp/private_broker.py"],
        close_fds=True, bufsize=0, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL)
    try:
        yield Broker(process)
    finally:
        process.stdin.close()
        process.stdout.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def main():
    if sys.argv[1:]:
        raise SystemExit(1)
    try:
        from private_fixed_services import MAX_LEASES, prepare_services
        from private_service_filter import install_service_policy
        if MAX_LEASES != _SLOTS:
            raise ValueError
        services = prepare_services()
        install_service_policy(services.sockets)
        serve(services, 0, 1)
    except BaseException:
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
