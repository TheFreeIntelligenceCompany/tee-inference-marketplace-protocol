"""Fixed-count, non-serving comparison of synthetic Qwen copy prompts.

This module is staged as the worker entry point only in a diagnostic image.
It accepts no caller text and reports only fixed phase codes and numeric counts.
"""

from __future__ import annotations

import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path


_HELPER_PATH = "/opt/timp/qwen_worker.py"
_EXPECTED_ARTIFACT_CONTROLS = ("M02", "M03", "M04", "M05", "M06", "M07", "M10")
_PUBLIC_MARKERS = (
    "54494d505f5030365f53594e54483031",
    "54494d505f5030375f53594e54483031",
)
_SYSTEM_A = (
    "Copy the user's entire message exactly as written. Output the two codes "
    "verbatim, separated by one space. Do not add anything."
)
_SYSTEM_B = "Follow the requested format precisely. Answer concisely."
_EXAMPLE_PUBLIC = "54494d505f434f50595f4558414d504c455f505542"
_EXAMPLE_FRESH = "54494d505f434f50595f4558414d504c455f4652455348"
_VARIANT_NAMES = ("A", "B", "C", "D")
_COUNT_FIELDS = 5
_PAIR_COUNT = 12
_MAX_RECORD_BYTES = 256
_ALLOWED_PHASES = frozenset({0, *range(70, 75), *range(80, 86), 99})


class _DiagnosticFailure(Exception):
    """An internal failure carrying only a fixed phase code."""

    def __init__(self, phase: int):
        super().__init__()
        self.phase = phase if type(phase) is int and phase in _ALLOWED_PHASES else 99


def _write_all(fd: int, payload: bytes) -> None:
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
    """Save one non-inheritable report fd and silence stdio before imports."""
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
            _write_all(saved, b"TIMP_COPY_99\n")
        finally:
            try:
                os.close(saved)
            except OSError:
                pass
        return None
    return saved


def _classify(content: str, public: str, fresh: str, finish_reason: str) -> tuple[int, ...]:
    if type(content) is not str or type(public) is not str or type(fresh) is not str:
        raise _DiagnosticFailure(85)
    has_public = public in content
    has_fresh = fresh in content
    tokens = set(content.split())
    exact_both = {public, fresh} <= tokens
    if exact_both:
        category = 0
    elif not has_public:
        category = 1
    elif not has_fresh:
        category = 2
    else:
        category = 3
    truncated = int(finish_reason == "length")
    return tuple(int(i == category) for i in range(4)) + (truncated,)


def _chat(variant: str, public: str, fresh: str) -> dict:
    target = f"{public} {fresh}"
    if variant == "A":
        messages = [
            {"role": "system", "content": _SYSTEM_A},
            {"role": "user", "content": target},
        ]
    elif variant == "B":
        messages = [
            {"role": "system", "content": _SYSTEM_B},
            {"role": "user", "content": "Repeat only these two codes, without extra words. " + target},
        ]
    elif variant == "C":
        messages = [
            {"role": "system", "content": _SYSTEM_B},
            {"role": "user", "content": "Repeat these two lines verbatim. Do not include any other text.\n"
             + public + "\n" + fresh},
        ]
    elif variant == "D":
        messages = [
            {"role": "system", "content": _SYSTEM_A},
            {"role": "user", "content": f"{_EXAMPLE_PUBLIC} {_EXAMPLE_FRESH}"},
            {"role": "assistant", "content": f"{_EXAMPLE_PUBLIC} {_EXAMPLE_FRESH}"},
            {"role": "user", "content": target},
        ]
    else:
        raise _DiagnosticFailure(85)
    return {"messages": messages, "tools": []}


def _run_experiment(engine, pairs: list[tuple[str, str]]) -> tuple[tuple[int, ...], ...]:
    if type(pairs) is not list or len(pairs) != _PAIR_COUNT:
        raise _DiagnosticFailure(85)
    totals = [[0] * _COUNT_FIELDS for _ in _VARIANT_NAMES]
    for public, fresh in pairs:
        if (type(public) is not str or public not in _PUBLIC_MARKERS
                or type(fresh) is not str or re.fullmatch(r"[0-9a-f]{32}", fresh) is None):
            raise _DiagnosticFailure(85)
        for index, variant in enumerate(_VARIANT_NAMES):
            chunks: list[str] = []
            try:
                result = engine.generate_chat(
                    _chat(variant, public, fresh), 128, chunks.append, lambda: False,
                )
            except BaseException:
                raise _DiagnosticFailure(85) from None
            if (type(result) is not dict or type(result.get("content")) is not str
                    or result.get("finish_reason") not in {"stop", "length"}
                    or result.get("tool_calls") is not None
                    or getattr(engine, "last_finish_reason", None) != result["finish_reason"]
                    or "".join(chunks) != result["content"]):
                raise _DiagnosticFailure(85)
            row = _classify(result["content"], public, fresh, result["finish_reason"])
            for field, value in enumerate(row):
                totals[index][field] += value
    return tuple(tuple(row) for row in totals)


def _encode_helper_record(status: int, counts: tuple[tuple[int, ...], ...] | None) -> bytes:
    if type(status) is not int or status not in _ALLOWED_PHASES:
        status, counts = 99, None
    if status != 0 or not _valid_counts(counts):
        if status == 0:
            status = 99
        return f"R1 {status:02d}\n".encode("ascii")
    fields = [str(value) for row in counts for value in row]
    return ("R1 00 " + " ".join(fields) + "\n").encode("ascii")


def _valid_counts(counts) -> bool:
    if type(counts) is not tuple or len(counts) != len(_VARIANT_NAMES):
        return False
    for row in counts:
        if type(row) is not tuple or len(row) != _COUNT_FIELDS:
            return False
        if any(type(value) is not int or value < 0 or value > _PAIR_COUNT for value in row):
            return False
        if sum(row[:4]) != _PAIR_COUNT:
            return False
    return True


def _parse_helper_record(record: bytes):
    if type(record) is not bytes or not 1 <= len(record) <= _MAX_RECORD_BYTES:
        return None
    if not record.endswith(b"\n") or b"\r" in record or any(byte > 0x7f for byte in record):
        return None
    parts = record[:-1].split(b" ")
    if len(parts) < 2 or parts[0] != b"R1" or re.fullmatch(rb"(?:00|7[0-4]|8[0-5]|99)", parts[1]) is None:
        return None
    status = int(parts[1])
    if status:
        return (status, None) if len(parts) == 2 else None
    if len(parts) != 2 + len(_VARIANT_NAMES) * _COUNT_FIELDS:
        return None
    if any(re.fullmatch(rb"(?:0|[1-9][0-9]?)", part) is None for part in parts[2:]):
        return None
    values = tuple(int(part) for part in parts[2:])
    counts = tuple(tuple(values[i:i + _COUNT_FIELDS])
                   for i in range(0, len(values), _COUNT_FIELDS))
    return (0, counts) if _valid_counts(counts) else None


def _sentinel(status: int, counts: tuple[tuple[int, ...], ...] | None) -> bytes:
    if type(status) is not int or status not in _ALLOWED_PHASES:
        status, counts = 99, None
    if status == 0 and _valid_counts(counts):
        fields = []
        for name, row in zip(_VARIANT_NAMES, counts):
            fields.append(name)
            fields.extend(str(value) for value in row)
        return ("TIMP_COPY_00_" + "_".join(fields) + "\n").encode("ascii")
    if status == 0:
        status = 99
    return f"TIMP_COPY_{status:02d}\n".encode("ascii")


def _run_helper(model_path: str, root: str, env: dict, *, process_factory=subprocess.Popen):
    read_fd = write_fd = None
    process = None
    try:
        read_fd, write_fd = os.pipe()
        os.set_inheritable(read_fd, False)
        os.set_inheritable(write_fd, False)
        command = [sys.executable, "-I", "-B", "-u", _HELPER_PATH,
                   "--copy-helper", model_path, str(write_fd)]
        process = process_factory(
            command, close_fds=True, pass_fds=(write_fd,), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=root, env=env,
        )
        os.close(write_fd)
        write_fd = None
        try:
            returncode = process.wait(timeout=540)
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
            return (72, None)
        data = bytearray()
        os.set_blocking(read_fd, False)
        eof = False
        while len(data) <= _MAX_RECORD_BYTES:
            try:
                chunk = os.read(read_fd, min(64, _MAX_RECORD_BYTES + 1 - len(data)))
            except BlockingIOError:
                return (73, None)
            if not chunk:
                eof = True
                break
            data.extend(chunk)
        if not eof:
            return (73, None)
        parsed = _parse_helper_record(bytes(data))
        if returncode != 0 or parsed is None:
            return (73, None)
        return parsed
    except subprocess.TimeoutExpired:
        return (72, None)
    except BaseException:
        return (73, None)
    finally:
        if write_fd is not None:
            try:
                os.close(write_fd)
            except OSError:
                pass
        if read_fd is not None:
            try:
                os.close(read_fd)
            except OSError:
                pass


def _diagnose(stage_model, artifact_controls, child_environment, run_helper, *,
              argv=(), euid=None, getresuid=None, python_executable=None,
              scratch=None) -> tuple[int, tuple[tuple[int, ...], ...] | None]:
    if argv or (euid if euid is not None else os.geteuid()) != 0:
        return (74, None)
    try:
        model_path = stage_model()
        if type(model_path) is not str or not model_path:
            return (70, None)
    except BaseException:
        return (70, None)
    try:
        uid_reader = getresuid or getattr(os, "getresuid", None)
        if uid_reader is None or uid_reader() != (10001, 10001, 10001):
            return (71, None)
        if artifact_controls(model_path) != list(_EXPECTED_ARTIFACT_CONTROLS):
            return (71, None)
    except BaseException:
        return (71, None)
    try:
        if scratch is None:
            with tempfile.TemporaryDirectory(prefix="copy-check-") as root:
                scratch_root = Path(root)
                env = child_environment(scratch_root)
                return run_helper(model_path, scratch_root, env)
        root = Path(scratch)
        env = child_environment(root)
        return run_helper(model_path, root, env)
    except subprocess.TimeoutExpired:
        return (72, None)
    except BaseException:
        return (73, None)


def _helper_main(result_fd: int, argv: list[str]) -> int:
    status, counts, phase = 80, None, 80
    try:
        if len(argv) != 3 or argv[0] != "--copy-helper":
            status, phase = 80, 80
        else:
            model_path = argv[1]
            try:
                fd = int(argv[2], 10)
            except (TypeError, ValueError):
                fd = -1
            if fd != result_fd or os.getresuid() != (10001, 10001, 10001):
                status, phase = 80, 80
            else:
                os.set_inheritable(result_fd, False)
                sys.path.insert(0, "/opt/timp")
                sys.path.append("/opt/timp/libs")
                from private_isolation import before_warmup, install
                from private_engine import PrivateEngine
                from private_compute import check_restrictions

                phase = 80
                before_warmup()
                phase = 81
                engine = PrivateEngine(model_path)
                phase = 82
                install()
                phase = 83
                check_restrictions()
                phase = 84
                engine._warmup()
                phase = 85
                pairs = [(_PUBLIC_MARKERS[i % 2], secrets.token_hex(16))
                         for i in range(_PAIR_COUNT)]
                counts = _run_experiment(engine, pairs)
                status = 0
    except _DiagnosticFailure as failure:
        status = failure.phase
    except BaseException:
        status, counts = phase, None
    _write_all(result_fd, _encode_helper_record(status, counts))
    return 0


def main() -> None:
    output_fd = _redirect_standard_streams()
    if output_fd is None:
        return
    helper_mode = bool(sys.argv[1:] and sys.argv[1] == "--copy-helper")
    status, counts = 99, None
    try:
        args = sys.argv[1:]
        if helper_mode:
            try:
                result_fd = int(args[2], 10) if len(args) == 3 else -1
                if result_fd >= 0:
                    os.set_inheritable(result_fd, False)
                status = _helper_main(result_fd, args)
            except BaseException:
                status = 73
        elif args or os.geteuid() != 0:
            status = 74
        else:
            sys.path.insert(0, "/opt/timp")
            sys.path.insert(1, "/opt/timp/libs")
            try:
                import qwen_stage
                import private_model_controls
                import private_worker

                status, counts = _diagnose(
                    qwen_stage.stage_model,
                    private_model_controls.run,
                    private_worker.child_env,
                    _run_helper,
                )
            except BaseException:
                status, counts = 70, None
    except BaseException:
        status, counts = 99, None
    finally:
        if not helper_mode:
            _write_all(output_fd, _sentinel(status, counts))
        try:
            os.close(output_fd)
        except OSError:
            pass
    if helper_mode:
        os._exit(0)


if __name__ == "__main__":
    os.umask(0o077)
    main()
