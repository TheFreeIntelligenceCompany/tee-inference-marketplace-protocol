"""Synthetic-only controller startup diagnosis; never opens a listener."""

import os
import sys


_SWAP_HEADER = ("Filename", "Type", "Size", "Used", "Priority")
_SENTINELS = {
    0: b"TIMP_BOOT_DIAGNOSTIC_00\n",
    70: b"TIMP_BOOT_DIAGNOSTIC_70\n",
    71: b"TIMP_BOOT_DIAGNOSTIC_71\n",
    72: b"TIMP_BOOT_DIAGNOSTIC_72\n",
    73: b"TIMP_BOOT_DIAGNOSTIC_73\n",
    74: b"TIMP_BOOT_DIAGNOSTIC_74\n",
    75: b"TIMP_BOOT_DIAGNOSTIC_75\n",
    80: b"TIMP_BOOT_DIAGNOSTIC_80\n",
    81: b"TIMP_BOOT_DIAGNOSTIC_81\n",
    82: b"TIMP_BOOT_DIAGNOSTIC_82\n",
    83: b"TIMP_BOOT_DIAGNOSTIC_83\n",
    84: b"TIMP_BOOT_DIAGNOSTIC_84\n",
    85: b"TIMP_BOOT_DIAGNOSTIC_85\n",
    86: b"TIMP_BOOT_DIAGNOSTIC_86\n",
    87: b"TIMP_BOOT_DIAGNOSTIC_87\n",
    88: b"TIMP_BOOT_DIAGNOSTIC_88\n",
    89: b"TIMP_BOOT_DIAGNOSTIC_89\n",
    90: b"TIMP_BOOT_DIAGNOSTIC_90\n",
    91: b"TIMP_BOOT_DIAGNOSTIC_91\n",
    92: b"TIMP_BOOT_DIAGNOSTIC_92\n",
    93: b"TIMP_BOOT_DIAGNOSTIC_93\n",
    99: b"TIMP_BOOT_DIAGNOSTIC_99\n",
}


class _StopBeforeServing(Exception):
    pass


class _ServerStub:
    """Accept only the controller's pre-listen setup operations."""

    def server_activate(self):
        raise _StopBeforeServing

    def serve_forever(self):
        raise _StopBeforeServing


def _sentinel(code):
    if type(code) is not int:
        code = 99
    return _SENTINELS.get(code, _SENTINELS[99])


def _emit(output_fd, code):
    payload = _sentinel(code)
    offset = 0
    while offset < len(payload):
        try:
            written = os.write(output_fd, payload[offset:])
        except OSError:
            return
        if written <= 0:
            return
        offset += written


def _classify_swap_status(read_text):
    """Return only fixed details for /proc/swaps; never retain or report its text."""
    try:
        contents = read_text()
    except FileNotFoundError:
        return 90
    except (OSError, UnicodeError):
        return 91
    if not isinstance(contents, str):
        return 91
    lines = contents.splitlines()
    if not lines or tuple(lines[0].split()) != _SWAP_HEADER:
        return 91
    if len(lines) == 1:
        # The isolated child reported a swap refusal while this snapshot is
        # clean. Preserve that discrepancy as unknown instead of guessing.
        return 99
    for line in lines[1:]:
        fields = line.split()
        if len(fields) != 5:
            return 91
        try:
            size, used, priority = (int(fields[index], 10) for index in (2, 3, 4))
        except ValueError:
            return 91
        if size < 0 or used < 0:
            return 91
    return 92


def _swap_status_code():
    from pathlib import Path

    code = _classify_swap_status(
        lambda: Path("/proc/swaps").read_text(encoding="ascii")
    )
    if code == 90 and _zero_swap_counters():
        return 93
    return code


def _zero_swap_counters():
    from pathlib import Path

    try:
        contents = Path("/proc/meminfo").read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return False
    return _classify_zero_swap_counters(contents)


def _classify_zero_swap_counters(contents):
    if not isinstance(contents, str):
        return False
    lines = contents.splitlines()
    values = {}
    for line in lines:
        fields = line.split()
        if fields and fields[0] in {"SwapTotal:", "SwapFree:"}:
            if fields[0] in values or len(fields) != 3 or fields[2] != "kB":
                return False
            try:
                value = int(fields[1], 10)
            except ValueError:
                return False
            if value != 0:
                return False
            values[fields[0]] = value
    return values == {"SwapTotal:": 0, "SwapFree:": 0}


def _phase_code(code):
    if type(code) is not int:
        return 99
    if code == 81:
        return _swap_status_code()
    return code if code in _SENTINELS and code not in (0, 90, 91, 92, 93, 99) else 99


def _diagnose(worker, bound_socket=None):
    """Run the controller's exact pre-listen path with TLS replaced by a stop."""
    reached_tls_boundary = False
    original_server_context = worker.server_context

    def stop_before_tls(*, boot_fingerprints):
        nonlocal reached_tls_boundary
        reached_tls_boundary = True
        raise _StopBeforeServing

    worker.server_context = stop_before_tls
    try:
        server = _ServerStub()
        server.socket = bound_socket
        worker.start(server)
    except _StopBeforeServing:
        return 0 if reached_tls_boundary else 99
    except SystemExit as exc:
        if reached_tls_boundary and type(exc.code) is int and exc.code == 74:
            return 0
        return _phase_code(exc.code)
    except BaseException:
        return 99
    finally:
        worker.server_context = original_server_context
    return 99


def _redirect_standard_streams():
    """Save a non-inheritable result fd, then silence all standard streams."""
    try:
        saved = os.dup(1)
    except BaseException:
        return None
    try:
        os.set_inheritable(saved, False)
        sink = os.open(os.devnull, os.O_RDWR)
        try:
            for fd in (0, 1, 2):
                os.dup2(sink, fd)
        finally:
            if sink > 2:
                os.close(sink)
    except BaseException:
        try:
            _emit(saved, 99)
        except BaseException:
            pass
        finally:
            try:
                os.close(saved)
            except OSError:
                pass
        return None
    return saved


def main():
    try:
        output_fd = _redirect_standard_streams()
    except BaseException:
        return
    if output_fd is None:
        return
    code = 99
    try:
        sys.path.insert(0, "/opt/timp")
        sys.path.insert(1, "/opt/timp/libs")
        import private_worker

        # Bind the same descriptor as production, but never call listen().
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("", 22))
            code = _diagnose(private_worker, probe)
    except BaseException:
        code = 99
    finally:
        try:
            _emit(output_fd, code)
        finally:
            os.close(output_fd)


if __name__ == "__main__":
    os.umask(0o077)
    main()
