"""Run three isolated, non-serving private boot rehearsals and report one code."""

from __future__ import annotations

import os
import subprocess
import sys


_HELPER_PATH = "/opt/timp/qwen_worker.py"
_EXPECTED_ARTIFACT_CONTROLS = ["M02", "M03", "M04", "M05", "M06", "M07", "M10"]
_FIXED_CODES = frozenset({0, *range(70, 75), *range(80, 90), *range(94, 99), 99})
_REFUSAL_MESSAGES = {
    "synthetic lifecycle output omitted its fresh marker": 94,
    "synthetic lifecycle result lost its own markers": 95,
    "synthetic lifecycle result exposed another marker": 96,
    "synthetic buyer stream intervals did not overlap": 97,
    "synthetic lifecycle receipt is invalid": 98,
    "synthetic lifecycle output did not verify": 98,
}


def _sentinel(completed: int, status: int) -> bytes:
    if type(completed) is not int or not 0 <= completed <= 3:
        completed, status = 0, 99
    if type(status) is not int or status not in _FIXED_CODES:
        status = 99
    if status == 0 and completed != 3:
        status = 99
    return f"TIMP_REHEARSAL_{completed}_{status:02d}\n".encode("ascii")


def _emit(fd: int, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        try:
            written = os.write(fd, payload[offset:])
        except OSError:
            return
        if written <= 0:
            return
        offset += written


def _redirect_standard_streams() -> int | None:
    """Keep a private result fd and silence inherited streams before app imports."""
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
            _emit(saved, _sentinel(0, 99))
        finally:
            try:
                os.close(saved)
            except OSError:
                pass
        return None
    return saved


def _refusal_phase(refusal: BaseException) -> int:
    """Map only exact known refusal causes; never stringify arbitrary errors."""
    code = getattr(refusal, "code", None)
    if type(code) is not int or code not in range(80, 90):
        return code if type(code) is int and code in range(94, 99) else 99
    current = getattr(refusal, "__context__", None)
    seen: set[int] = set()
    for _ in range(8):
        if current is None or id(current) in seen:
            break
        seen.add(id(current))
        if type(current) is RuntimeError and len(current.args) == 1:
            message = current.args[0]
            if type(message) is str and message in _REFUSAL_MESSAGES:
                return _REFUSAL_MESSAGES[message]
        current = getattr(current, "__context__", None)
    return code


def _helper_result(check, model_path: str, refusal_type: type[BaseException]) -> int:
    try:
        check(model_path)
    except refusal_type as refusal:
        return _refusal_phase(refusal)
    except BaseException:
        return 99
    return 0


def _diagnose(stage_model, artifact_controls, run_subprocess=subprocess.run, *,
              argv=(), euid=None, getresuid=None,
              python_executable=None) -> tuple[int, int]:
    """Stage once, then run up to three independent helper processes."""
    if argv or (euid if euid is not None else os.geteuid()) != 0:
        return 74, 0
    try:
        model_path = stage_model()
        if type(model_path) is not str or not model_path:
            return 70, 0
    except BaseException:
        return 70, 0
    try:
        uid_reader = getresuid or getattr(os, "getresuid", None)
        if uid_reader is None or uid_reader() != (10001, 10001, 10001):
            return 71, 0
        controls = artifact_controls(model_path)
        if controls != _EXPECTED_ARTIFACT_CONTROLS:
            return 71, 0
    except BaseException:
        return 71, 0

    interpreter = python_executable or sys.executable
    completed = 0
    for _ in range(3):
        command = [interpreter, "-I", "-B", "-u", _HELPER_PATH,
                   "--synthetic-helper", model_path]
        try:
            result = run_subprocess(
                command,
                close_fds=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=540,
                check=True,
            )
        except subprocess.TimeoutExpired:
            return 72, completed
        except subprocess.CalledProcessError as exc:
            code = exc.returncode
            if type(code) is int and code in range(80, 90):
                return code, completed
            if type(code) is int and code in range(94, 99):
                return code, completed
            return 73, completed
        except BaseException:
            return 73, completed
        if (type(getattr(result, "returncode", None)) is not int
                or result.returncode != 0
                or getattr(result, "stdout", None) != b"passed\n"):
            return 73, completed
        completed += 1
    return 0, completed


def _helper_main(output_fd: int, argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "--synthetic-helper":
        return 89
    if os.geteuid() != 10001:
        return 89
    try:
        sys.path.insert(0, "/opt/timp")
        sys.path.insert(1, "/opt/timp/libs")
        from private_boot import StartupRefusal, check

        status = _helper_result(check, argv[1], StartupRefusal)
    except BaseException:
        status = 99
    if status == 0:
        _emit(output_fd, b"passed\n")
        return 0
    return status


def main() -> None:
    output_fd = _redirect_standard_streams()
    if output_fd is None:
        return
    status, completed = 99, 0
    try:
        args = sys.argv[1:]
        if args and args[0] == "--synthetic-helper":
            status = _helper_main(output_fd, args)
        elif args or os.geteuid() != 0:
            status = 74
        else:
            sys.path.insert(0, "/opt/timp")
            sys.path.insert(1, "/opt/timp/libs")
            try:
                import qwen_stage
                import private_model_controls

                status, completed = _diagnose(
                    qwen_stage.stage_model,
                    private_model_controls.run,
                )
            except BaseException:
                status, completed = 70, 0
    except BaseException:
        status, completed = 99, 0
    finally:
        is_helper = bool(sys.argv[1:] and sys.argv[1] == "--synthetic-helper")
        if not is_helper:
            _emit(output_fd, _sentinel(completed, status))
        os.close(output_fd)
    if is_helper:
        raise SystemExit(status)


if __name__ == "__main__":
    os.umask(0o077)
    main()
