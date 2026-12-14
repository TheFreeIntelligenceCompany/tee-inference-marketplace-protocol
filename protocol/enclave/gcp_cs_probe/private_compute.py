"""One isolated vLLM lifetime per order. No TLS, RPC or cloud credentials here."""
import errno
import os
import secrets
import select
import socket
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, "/opt/timp")
    # Preserve vLLM’s pinned dependencies. Only add missing wire libraries.
    sys.path.append("/opt/timp/libs")

from coincurve import PrivateKey
from nacl.public import PrivateKey as BoxKey

from private_funding import (MAX_FUNDING_REQUEST_BYTES, funding_request,
                             sign_funding_ack, validate_funding)
from private_transport import (PRIVATE_TRANSPORT_VERSION, encrypt_delta, open_private_order,
                               PRIVATE_ORDER_FRAME_LIMIT, receive, send, split_delta_text,
                               validate_private_ciphertext)
from qwen_link import digest, encode, identity, session
from timp.wire import (address_from_privkey, envelope_to_dict, terms_from_dict,
                       voucher_from_dict)


def check_restrictions():
    """Require kernel refusals, without creating files or sending any packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM):
            raise RuntimeError("socket allowed")
    except PermissionError as exc:
        if exc.errno != errno.EPERM:
            raise
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except PermissionError as exc:
        if exc.errno != errno.EPERM:
            raise
    else:
        os.close(fd)
        raise RuntimeError("writable open allowed")


def admit(install, create):
    # No fallback, even for a public test prompt.
    install()
    check_restrictions()
    return create()


def keys():
    return BoxKey.generate(), PrivateKey(), PrivateKey()


def run_child(source, sink, path):
    from private_attestation import bound_settings
    from private_engine import PrivateEngine, profile
    from private_isolation import before_warmup, install, MAPPING_FAILURES, SOCKET_FAILURES
    from private_receipt import Session
    from qwen_stage import MODEL_ID

    start = receive(source, 8192)
    if not isinstance(start, dict) or start.get("transport") != PRIVATE_TRANSPORT_VERSION:
        raise ValueError("unsupported private transport version")
    limit = start["max_tokens"]
    batch_size = start.get("batch_size", 1)
    approved = profile(limit, batch_size=batch_size)
    # Only pre-key setup can report a failure category. No exception text,
    # tracebacks or model data leave this process.
    try:
        before_warmup()
        engine = PrivateEngine(path) if batch_size == 1 else PrivateEngine(path, batch_size=batch_size)
    except Exception as exc:
        stage = "startup"
        trace = exc.__traceback__
        while trace:
            name = trace.tb_frame.f_code.co_name
            if name in {"before_warmup", "_init_local_rank", "_release_cpu_groups", "_warmup", "_sampling_params", "_validate_sampling", "guarded",
                        "_model_directory", "generate_chat", "from_pretrained"}:
                stage = name.strip("_")
            trace = trace.tb_next
        send(sink, {"failure": stage})
        raise
    send(sink, {"stage": "warm"})
    try:
        def ready_keys():
            # Prove a second public generation can run under the final
            # restrictions. A failure must precede creation of any job key.
            engine._warmup()
            return keys()

        box, meter, signer = admit(install, ready_keys)
    except Exception as exc:
        stage = "isolate"
        trace = exc.__traceback__
        while trace:
            name = trace.tb_frame.f_code.co_name
            if name in {"_require_child_identity", "_audit_inherited_fds", "_audit_shared_file_mappings",
                        "_install_filter", "_load_libseccomp", "_resolve_syscall", "_add_rule",
                        "check_restrictions", "keys", "_warmup"}:
                stage = name.strip("_")
            trace = trace.tb_next
        # Classify fixed, pre-key policy denials only. Never emit a file
        # name, descriptor number, exception text or process state.
        message = str(exc)
        if message in {
            "cannot verify inference child swap status",
            "inference child requires swap to be disabled",
        }:
            stage = "swap"
        elif message in {
            "cannot verify inference child dumpability",
            "cannot disable inference child dumpability",
            "inference child remains dumpable",
            "inference child became dumpable during confinement",
        }:
            stage = "dumpability"
        elif stage == "audit_shared_file_mappings" and message in MAPPING_FAILURES:
            stage = message
        elif stage == "audit_inherited_fds":
            stage = {
                "inference child inherited a socket descriptor": "inherited_socket",
                "inference child inherited a writable regular file": "writable_file",
                "inference child inherited a writable non-GPU device": "writable_device",
                "inference child standard descriptors must use /dev/null": "standard_streams",
            }.get(message, stage)
            if message in SOCKET_FAILURES:
                stage = message
        send(sink, {"failure": stage})
        raise
    settings = bound_settings(approved, bytes.fromhex(start["der"]), secrets.token_hex(32))
    h = identity(bytes.fromhex(start["challenge"]), start["runtime"], MODEL_ID, settings,
                 bytes(box.public_key).hex(), address_from_privkey(meter), address_from_privkey(signer))
    send(sink, {"identity": h})
    bundle = receive(source)
    if bundle["identity"] != h:
        raise ValueError("identity mismatch")
    execution = session(bundle, session_factory=Session)
    started = time.monotonic()
    public_request = receive(source, MAX_FUNDING_REQUEST_BYTES)
    if public_request == {"probe": "finish"}:
        return
    if time.monotonic() - started > 240:
        raise ValueError("stale request")
    approved_public = validate_funding(public_request, h["meter"])
    proof_ref = digest(b"proof", bundle)
    acknowledgment = sign_funding_ack(approved_public, proof_ref, signer)
    send(sink, acknowledgment)
    sealed_request = receive(source, PRIVATE_ORDER_FRAME_LIMIT)
    if (time.monotonic() - started > 240 or type(sealed_request) is not dict
            or set(sealed_request) != {"sealed"}):
        raise ValueError("stale request")
    validate_private_ciphertext(sealed_request, "sealed")
    payload = open_private_order(sealed_request, box)
    terms = terms_from_dict(payload["terms"])
    voucher = voucher_from_dict(payload["voucher"])

    def generate(chat):
        # Session invokes this only after checking the complete order preflight.
        # The public state read already preceded sealed input; bind this exact
        # order to that one acknowledged channel before opening the model.
        if encode(funding_request(payload)) != encode(approved_public):
            raise ValueError("funding request differs from approved order")
        index = 0

        def cancelled():
            return bool(select.select([source], [], [], 0)[0])

        def emit(text):
            nonlocal index
            if cancelled():
                raise InterruptedError
            fragments = split_delta_text(text, voucher.job, index)
            for fragment in fragments:
                if cancelled():
                    raise InterruptedError
                send(sink, encrypt_delta(voucher.job, index, fragment, terms.reader, signer))
                index += 1

        result = engine.generate_chat(chat, limit, emit, cancelled)
        if cancelled():
            raise InterruptedError
        return result

    envelope = execution.execute(payload, meter, signer, generate)
    send(sink, {"envelope": envelope_to_dict(envelope), "buyer": payload["buyer"], "meter": h["meter"]})


if __name__ == "__main__":
    # Only the two anonymous pipes are inherited in addition to /dev/null.
    try:
        with os.fdopen(int(sys.argv[1]), "rb", buffering=0) as src, \
                os.fdopen(int(sys.argv[2]), "wb", buffering=0) as dst:
            os.set_inheritable(src.fileno(), False)
            os.set_inheritable(dst.fileno(), False)
            run_child(src, dst, sys.argv[3])
    except BaseException:
        os._exit(1)
    os._exit(0)
