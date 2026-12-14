"""Internal synthetic lifecycle checks run before the private server listens.

This module has no service, cloud, chain, or wallet interface. The controls
exercise the production inference child over its anonymous pipe protocol and
return only fixed qualification labels with hashes of random markers.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import hashlib
import os
import re
import select
import secrets
import signal
import tempfile
import time
from typing import Any


_CAP = 128
_MAX_RUN_SECONDS = 480
_START_TIMEOUT = 300
_IDENTITY_TIMEOUT = 30
_ORDER_TIMEOUT = 240
_KILL_REAP_TIMEOUT = 30
_MARKERS = {
    "P05": "54494d505f5030355f53594e54483031",
    "P06": "54494d505f5030365f53594e54483031",
    "P07": "54494d505f5030375f53594e54483031",
}
_ECHO_SYSTEM_INSTRUCTION = (
    "Copy the user's entire message exactly as written. "
    "Output the two codes verbatim, separated by one space. Do not add anything."
)
_COPY_EXAMPLE = "54494d505f434f50595f4558414d504c455f505542 54494d505f434f50595f4558414d504c455f4652455348"


class StartupFailure(Exception):
    """A fixed, non-sensitive startup refusal for the boot supervisor."""

    def __init__(self, code: int):
        if type(code) is not int or code not in range(80, 90):
            code = 89
        self.code = code
        super().__init__("startup refused")


def _child_startup_failure(stage: Any, code_out: list[int] | None = None) -> None:
    """Translate bounded labels from the existing anonymous child pipe."""
    if stage == "swap":
        code = 81
    elif stage == "dumpability":
        code = 82
    elif stage in {"inherited_socket", "writable_file", "writable_device",
                   "standard_streams", "descriptor"} or (
            isinstance(stage, str) and (stage.startswith("socket_") or "_socket_" in stage)
    ):
        code = 83
    elif stage == "mapping" or (isinstance(stage, str) and stage.startswith("mapping_")):
        code = 84
    else:
        code = 80
    if code_out is not None:
        code_out[:] = [code]
    raise StartupFailure(code)


def _scratch_failure_code(reason: Any) -> int:
    if reason == "watch":
        return 85
    if reason in ("changed", "rescan"):
        return 86
    if reason == "cleanup":
        return 87
    return 80


def _fingerprint_boot_markers(crash_markers: Any, overlap_markers: Any) -> dict[str, str]:
    """Validate the three labelled random markers and return only their hashes."""
    fixed = [_MARKERS[label] for label in ("P05", "P06", "P07")]
    if (len(set(fixed)) != 3
            or type(crash_markers) is not list or len(crash_markers) != 2
            or crash_markers[0] != _MARKERS["P05"]
            or type(overlap_markers) is not list or len(overlap_markers) != 4
            or overlap_markers[:2] != [_MARKERS["P06"], _MARKERS["P07"]]):
        raise RuntimeError("synthetic lifecycle marker identity is invalid")
    random_markers = [crash_markers[1], *overlap_markers[2:]]
    if (any(type(marker) is not str or re.fullmatch(r"[0-9a-f]{32}", marker) is None
            for marker in random_markers)
            or len(set(random_markers)) != 3
            or set(random_markers).intersection(fixed)):
        raise RuntimeError("synthetic lifecycle marker identity is invalid")
    hashes = [hashlib.sha256(marker.encode("ascii")).hexdigest() for marker in random_markers]
    if len(set(hashes)) != 3 or "0" * 64 in hashes:
        raise RuntimeError("synthetic lifecycle marker identity is invalid")
    return {"P05": hashes[0], "P06": hashes[1], "P07": hashes[2]}


@dataclass
class _Job:
    source: Any
    sink: Any
    process: Any
    identity: dict[str, Any]
    execution: Any
    payload: dict[str, Any]
    reader: Any
    chat: dict[str, Any]
    public_marker: str
    random_marker: str
    scratch_fingerprint: bytes
    sealed: dict[str, str]
    parts: list[str]
    next_delta: int = 0
    first_delta: float | None = None
    finished: float | None = None
    result: dict[str, Any] | None = None


def _receive(source: Any, deadline: float, phase_seconds: float,
             code_out: list[int] | None = None, *, frame_limit: int | None = None
             ) -> dict[str, Any]:
    from private_transport import receive

    remaining = min(deadline - time.monotonic(), phase_seconds)
    if remaining <= 0 or not select.select([source], [], [], remaining)[0]:
        raise RuntimeError("synthetic lifecycle control timed out")
    frame = receive(source) if frame_limit is None else receive(source, frame_limit)
    if set(frame) == {"failure"}:
        _child_startup_failure(frame["failure"], code_out)
    return frame


def _scratch_snapshot() -> dict[str, bytes]:
    """Fingerprint owned compute temp roots without retaining their names."""
    from pathlib import Path
    import stat

    try:
        base = Path(tempfile.gettempdir())
        entries = list(base.iterdir())
    except OSError:
        raise RuntimeError("synthetic lifecycle scratch tree is unavailable") from None
    found: dict[str, bytes] = {}
    for entry in entries:
        if not entry.name.startswith("compute-"):
            continue
        try:
            info = entry.lstat()
        except OSError:
            raise RuntimeError("synthetic lifecycle scratch tree changed") from None
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or entry.is_symlink()):
            raise RuntimeError("synthetic lifecycle scratch root is invalid")
        fingerprint = hashlib.sha256(
            os.fsencode(entry.name)
            + info.st_dev.to_bytes(8, "big", signed=False)
            + info.st_ino.to_bytes(8, "big", signed=False)
        ).digest()
        found[entry.name] = fingerprint
    return found


def _private_order(execution: Any, chat: dict[str, Any], buyer: Any, reader: Any):
    """Create the pure, never-funded synthetic voucher used by the child test."""
    from private_receipt import CHAIN_ID, CONTRACT, DEPOSIT, RATES, SELLER
    from timp.wire import (
        ChannelTerms,
        JobVoucher,
        address_from_privkey,
        channel_id,
        domain_separator,
        sign_voucher,
        terms_to_dict,
        voucher_to_dict,
    )

    now = int(time.time())
    salt = secrets.token_bytes(32)
    channel_salt = secrets.token_bytes(32)
    terms = ChannelTerms(
        SELLER, execution.meter, bytes(reader.public_key), now + 900, RATES
    )
    buyer_address = address_from_privkey(buyer)
    channel = channel_id(
        CHAIN_ID, CONTRACT, buyer_address, channel_salt, terms, DEPOSIT
    )
    voucher = JobVoucher(
        channel, execution.job(chat, salt), DEPOSIT, terms.deadline - 60
    )
    signature = sign_voucher(
        buyer, domain_separator(CHAIN_ID, CONTRACT), voucher
    )
    payload = {
        "chat": chat,
        "salt": salt.hex(),
        "terms": terms_to_dict(terms),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": signature.hex(),
        "settings": execution.settings,
        "buyer": buyer_address,
        "channel_salt": channel_salt.hex(),
        "deposit": DEPOSIT,
    }
    execution._preflight(payload)
    return payload, voucher


def _request_public_funding(
    source: Any,
    sink: Any,
    payload: dict[str, Any],
    execution: Any,
    identity: dict[str, Any],
    run_deadline: float,
) -> None:
    """Validate the public-only request and its proof-bound child ack over pipes."""
    from private_funding import (
        MAX_FUNDING_ACK_BYTES,
        MAX_FUNDING_REQUEST_BYTES,
        funding_request,
        validate_funding,
        verify_funding_ack,
    )
    from private_transport import send
    from qwen_link import encode

    try:
        request = funding_request(payload)
        request_bytes = encode(request)
        if len(request_bytes) > MAX_FUNDING_REQUEST_BYTES:
            raise ValueError
        canonical = validate_funding(request, execution.meter)
        if encode(canonical) != request_bytes:
            raise ValueError
        send(sink, canonical)

        acknowledgment = _receive(
            source, run_deadline, _ORDER_TIMEOUT,
            frame_limit=MAX_FUNDING_ACK_BYTES,
        )
        if len(encode(acknowledgment)) > MAX_FUNDING_ACK_BYTES:
            raise ValueError
        verify_funding_ack(
            acknowledgment, canonical, execution.attestation_ref, identity["signer"]
        )
    except StartupFailure:
        raise
    except Exception:
        raise RuntimeError("synthetic lifecycle funding acknowledgment failed") from None


@contextlib.contextmanager
def _prepared_job(
    child_factory: Any,
    model_path: str,
    public_marker: str,
    random_marker: str,
    run_deadline: float,
):
    from coincurve import PrivateKey
    from nacl.public import PrivateKey as ReaderKey

    from private_attestation import _validate_identity
    from private_engine import profile
    from private_transport import (
        PRIVATE_TRANSPORT_VERSION,
        seal_private_order,
        send,
    )
    from qwen_link import session
    from qwen_stage import MODEL_ID as MODEL_DIGEST
    from private_receipt import Session

    challenge = secrets.token_bytes(32)
    runtime = "sha256:" + hashlib.sha256(
        b"TIMP synthetic boot-control runtime v1"
    ).hexdigest()
    der = b"TIMP-SYNTHETIC-CERTIFICATE-NOT-A-REAL-CERT\0" + secrets.token_bytes(32)
    trusted_profile = profile(_CAP)
    if (trusted_profile["runtime"]["enable_prefix_caching"] is not False
            or trusted_profile["runtime"]["max_num_seqs"] != 1):
        raise RuntimeError("synthetic lifecycle profile is not approved")

    chat = {
        "messages": [
            {"role": "system", "content": _ECHO_SYSTEM_INSTRUCTION},
            {"role": "user", "content": _COPY_EXAMPLE},
            {"role": "assistant", "content": _COPY_EXAMPLE},
            {"role": "user", "content": f"{public_marker} {random_marker}"},
        ],
        "tools": [],
    }
    before_scratch = _scratch_snapshot()
    created_names: set[str] = set()
    startup_code: list[int] = []
    def on_child_failure(reason: Any) -> int:
        return startup_code[0] if startup_code else _scratch_failure_code(reason)

    with child_factory(
        model_path, on_failure=on_child_failure
    ) as (source, sink, checkpoint):
        send(sink, {
            "der": der.hex(),
            "challenge": challenge.hex(),
            "runtime": runtime,
            "max_tokens": _CAP,
            "transport": PRIVATE_TRANSPORT_VERSION,
        })
        warm = _receive(source, run_deadline, _START_TIMEOUT, startup_code)
        if warm != {"stage": "warm"}:
            raise RuntimeError("synthetic lifecycle child did not warm")
        identity_frame = _receive(source, run_deadline, _IDENTITY_TIMEOUT, startup_code)
        identity = identity_frame.get("identity") if set(identity_frame) == {"identity"} else None
        if not isinstance(identity, dict) or identity.get("model") != MODEL_DIGEST:
            raise RuntimeError("synthetic lifecycle child identity is invalid")
        settings, generation = _validate_identity(
            identity, challenge, runtime, trusted_profile, der
        )
        if settings != identity["settings"] or len(generation) != 64:
            raise RuntimeError("synthetic lifecycle child profile is invalid")
        process = checkpoint()
        after_start_scratch = _scratch_snapshot()
        created = {name: fingerprint for name, fingerprint in after_start_scratch.items()
                   if name not in before_scratch}
        if len(created) != 1:
            raise RuntimeError("synthetic lifecycle did not create one private scratch root")
        created_names = set(created)
        scratch_fingerprint = next(iter(created.values()))

        # This intentionally artificial bundle is used only inside the child
        # pipe exercise. It is never sent to the server or an attestation API.
        bundle = {
            "identity": identity,
            "gpu": {"synthetic_boot_control": True},
            "google": {"synthetic_boot_control": True},
        }
        send(sink, bundle)
        execution = session(bundle, session_factory=Session)
        buyer, reader = PrivateKey(), ReaderKey.generate()
        payload, _ = _private_order(execution, chat, buyer, reader)
        sealed = seal_private_order(payload, identity["box"])
        _request_public_funding(
            source, sink, payload, execution, identity, run_deadline
        )
        yield _Job(
            source=source,
            sink=sink,
            process=process,
            identity=identity,
            execution=execution,
            payload=payload,
            reader=reader,
            chat=chat,
            public_marker=public_marker,
            random_marker=random_marker,
            scratch_fingerprint=scratch_fingerprint,
            sealed=sealed,
            parts=[],
        )
    after_exit_scratch = _scratch_snapshot()
    if created_names & set(after_exit_scratch):
        raise RuntimeError("synthetic lifecycle scratch root was not removed")


@contextlib.contextmanager
def _prepared_locked(*args: Any, **kwargs: Any):
    """Serialize model startup, then release the lock for generation."""
    import private_worker

    with contextlib.ExitStack() as stack:
        with private_worker.WARMUP:
            job = stack.enter_context(_prepared_job(*args, **kwargs))
        yield job


def _ensure_no_marker_bytes(frame: dict[str, Any], markers: tuple[str, ...]) -> None:
    from qwen_link import encode

    wire = encode(frame)
    if any(marker.encode("ascii") in wire for marker in markers):
        raise RuntimeError("synthetic private marker appeared in a wire frame")


def _open_delta(job: _Job, frame: dict[str, Any], markers: tuple[str, ...]) -> str:
    from private_transport import decrypt_delta
    from timp.wire import voucher_from_dict

    if set(frame) != {"delta"}:
        raise RuntimeError("synthetic lifecycle frame is not a delta")
    _ensure_no_marker_bytes(frame, markers)
    voucher = voucher_from_dict(job.payload["voucher"])
    text = decrypt_delta(
        frame, voucher.job, job.next_delta, job.reader, job.execution.signer
    )
    if job.first_delta is None:
        job.first_delta = time.monotonic()
    job.next_delta += 1
    job.parts.append(text)
    return text


def _finish_job(job: _Job, frame: dict[str, Any]) -> None:
    from timp.wire import envelope_from_dict

    if (set(frame) != {"envelope", "buyer", "meter"}
            or frame["buyer"] != job.payload["buyer"]
            or frame["meter"] != job.identity["meter"]):
        raise RuntimeError("synthetic lifecycle frame is not a final envelope")
    envelope = envelope_from_dict(frame["envelope"])
    if job.execution.check(job.payload, envelope) <= 0:
        raise RuntimeError("synthetic lifecycle receipt is invalid")
    result = job.execution.recover(job.payload, envelope, job.reader)
    streamed = "".join(job.parts)
    if streamed != result["content"] or result["status"] != "complete":
        raise RuntimeError("synthetic lifecycle output did not verify")
    if any(marker not in result["content"] for marker in (job.public_marker, job.random_marker)):
        raise RuntimeError("synthetic lifecycle output omitted its fresh marker")
    job.result = result
    job.finished = time.monotonic()


def _run_crash_control(
    child_factory: Any,
    model_path: str,
    run_deadline: float,
    prior_markers: list[str],
) -> tuple[bytes, dict[str, Any], list[str]]:
    from private_transport import receive, send

    public_marker = _MARKERS["P05"]
    random_marker = secrets.token_hex(16)
    markers = tuple((*prior_markers, public_marker, random_marker))
    with _prepared_locked(
        child_factory, model_path, public_marker,
        random_marker, run_deadline,
    ) as job:
        send(job.sink, job.sealed)
        first = _receive(job.source, run_deadline, _ORDER_TIMEOUT)
        _open_delta(job, first, markers)
        if job.process.poll() is not None:
            raise RuntimeError("synthetic P05 child exited before termination")
        job.process.send_signal(signal.SIGKILL)
        remaining = min(run_deadline - time.monotonic(), _KILL_REAP_TIMEOUT)
        if remaining <= 0 or job.process.wait(timeout=remaining) != -signal.SIGKILL:
            raise RuntimeError("synthetic P05 child was not reaped after termination")

        # Drain any frame already written before SIGKILL. A partial frame at
        # EOF is expected during abrupt termination; a final claim is not.
        seen = 1
        while seen <= 512:
            if not select.select([job.source], [], [], 0.05)[0]:
                break
            try:
                frame = receive(job.source)
            except EOFError:
                break
            if set(frame) == {"envelope", "buyer", "meter"}:
                raise RuntimeError("synthetic P05 crash produced a final claim")
            _open_delta(job, frame, markers)
            seen += 1
        if seen > 512:
            raise RuntimeError("synthetic P05 stream exceeded its frame bound")
        process = job.process
        identity = job.identity
        scratch_fingerprint = job.scratch_fingerprint

    if process.returncode != -signal.SIGKILL:
        raise RuntimeError("synthetic P05 worker exit status is invalid")
    return scratch_fingerprint, identity, [public_marker, random_marker]


def _run_restart_and_overlap(
    child_factory: Any,
    model_path: str,
    run_deadline: float,
    previous_markers: list[str],
    prior_jobs: list[tuple[bytes, dict[str, Any]]],
) -> list[str]:
    from private_transport import receive, send

    markers = [_MARKERS["P06"], _MARKERS["P07"]]
    random_markers = [secrets.token_hex(16) for _ in markers]
    all_markers = tuple((*previous_markers, *markers, *random_markers))
    jobs: list[_Job] = []
    with contextlib.ExitStack() as stack:
        for public_marker, random_marker in zip(markers, random_markers, strict=True):
            job = stack.enter_context(_prepared_locked(
                child_factory, model_path, public_marker,
                random_marker, run_deadline,
            ))
            jobs.append(job)

        identities = [entry[1] for entry in prior_jobs] + [job.identity for job in jobs]
        for index, left in enumerate(identities):
            for right in identities[index + 1:]:
                if any(left[field] == right[field] for field in ("settings", "box", "meter", "signer")):
                    raise RuntimeError("synthetic lifecycle identity was reused")
                if left["settings"]["generation"] == right["settings"]["generation"]:
                    raise RuntimeError("synthetic lifecycle generation was reused")
        roots = [entry[0] for entry in prior_jobs] + [job.scratch_fingerprint for job in jobs]
        if len(set(roots)) != len(roots):
            raise RuntimeError("synthetic lifecycle scratch directory was reused")
        if len({job.process.pid for job in jobs}) != len(jobs):
            raise RuntimeError("synthetic lifecycle worker process was reused")
        if any(job.process.poll() is not None for job in jobs):
            raise RuntimeError("synthetic lifecycle worker exited before authorization")

        # Both funding acknowledgments are verified. Release both sealed
        # orders together so their authenticated generation intervals overlap.
        for job in jobs:
            send(job.sink, job.sealed)
        active = {job.source: job for job in jobs}
        deadline = min(run_deadline, time.monotonic() + _ORDER_TIMEOUT)
        while active:
            remaining = deadline - time.monotonic()
            ready, _, _ = select.select(list(active), [], [], max(0.0, remaining))
            if not ready:
                raise RuntimeError("synthetic lifecycle generation timed out")
            for source in ready:
                job = active[source]
                frame = receive(source)
                if set(frame) == {"delta"}:
                    _open_delta(job, frame, all_markers)
                elif set(frame) == {"envelope", "buyer", "meter"}:
                    _ensure_no_marker_bytes(frame, all_markers)
                    _finish_job(job, frame)
                    active.pop(source)
                else:
                    raise RuntimeError("synthetic lifecycle returned an unsupported frame")

        starts = [job.first_delta for job in jobs]
        ends = [job.finished for job in jobs]
        if any(value is None for value in starts + ends):
            raise RuntimeError("synthetic lifecycle interval is incomplete")
        if max(starts) >= min(ends):
            raise RuntimeError("synthetic buyer stream intervals did not overlap")
        for job in jobs:
            content = job.result["content"] if job.result is not None else ""
            expected = {job.public_marker, job.random_marker}
            if not expected <= set(content.split()):
                raise RuntimeError("synthetic lifecycle result lost its own markers")
            if any(marker in content for marker in all_markers if marker not in expected):
                raise RuntimeError("synthetic lifecycle result exposed another marker")
            if job.process.returncode not in (None, 0):
                raise RuntimeError("synthetic lifecycle worker failed after inference")

    if any(job.process.returncode != 0 for job in jobs):
        raise RuntimeError("synthetic lifecycle worker did not exit cleanly")
    return markers + random_markers


def run(model_path: str) -> dict[str, str]:
    """Run bounded synthetic checks and return only random marker fingerprints."""
    phase = 80
    try:
        import private_worker

        child_factory = private_worker.child
        run_deadline = time.monotonic() + _MAX_RUN_SECONDS
        first_root, first_identity, first_markers = _run_crash_control(
            child_factory, model_path, run_deadline, []
        )
        phase = 88
        second_markers = _run_restart_and_overlap(
            child_factory, model_path, run_deadline, first_markers,
            [(first_root, first_identity)],
        )
        if any(marker in second_markers for marker in first_markers):
            raise RuntimeError("synthetic lifecycle marker was reused")
        return _fingerprint_boot_markers(first_markers, second_markers)
    except StartupFailure:
        raise
    except Exception:
        raise StartupFailure(phase) from None


__all__ = ["run", "StartupFailure"]
