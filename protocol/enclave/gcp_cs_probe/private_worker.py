"""IAP-only Confidential Space controller. Only the child holds inference keys."""
import contextlib
import os
from pathlib import Path
import re
import select
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

if __name__ == "__main__":
    sys.path.insert(0, "/opt/timp")
    sys.path.insert(1, "/opt/timp/libs")

from eth_abi import encode as abi
from eth_utils import to_checksum_address

from private_funding import (MAX_FUNDING_ACK_BYTES, MAX_FUNDING_REQUEST_BYTES,
                             validate_funding, verify_funding_ack)
from private_scratch import ScratchMutationGuard, TmpEntryMutationGuard, scratch_digest
from private_transport import (MAX_FRAME, PRIVATE_ORDER_FRAME_LIMIT,
                               PRIVATE_TRANSPORT_VERSION, receive, send, server_context,
                               validate_private_ciphertext)
from qwen_link import bound_challenge, digest, encode, gpu_nonce
from timp.execution_evidence import FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES
from timp.wire import envelope_from_dict, envelope_to_dict, terms_from_dict, terms_to_dict

HEX = re.compile("[0-9a-f]{64}")
SLOTS = threading.BoundedSemaphore(2)
ATTEST = threading.Lock()
WARMUP = threading.Lock()

# Publicly observable startup refusals are fixed phase codes only. Keep them
# out of request handling and never propagate an arbitrary child status.
_STARTUP_MODEL = 70
_STARTUP_ARTIFACTS = 71
_STARTUP_HELPER_TIMEOUT = 72
_STARTUP_HELPER = 73
_STARTUP_SETUP = 74
_STARTUP_EGRESS = 75
_LIFECYCLE_CODES = frozenset(range(80, 90))
GUEST_WATCH_ROOTS = (Path("/var/tmp"), Path("/dev/shm"))
TMP_ENTRY_WATCH_ROOT = Path("/tmp")
_PREKEY_FAILURES = frozenset({
    "before_warmup", "init_local_rank", "release_cpu_groups", "startup", "warmup",
    "sampling_params", "validate_sampling", "guarded", "model_directory",
    "generate_chat", "from_pretrained", "isolate", "require_child_identity",
    "audit_inherited_fds", "audit_shared_file_mappings", "install_filter",
    "load_libseccomp", "resolve_syscall", "add_rule", "check_restrictions", "keys",
    "swap", "dumpability", "inherited_socket", "writable_file", "writable_device",
    "standard_streams",
})


def _canonical_address(value):
    if type(value) is not str:
        raise ValueError("invalid public address")
    try:
        canonical = to_checksum_address(value)
    except (TypeError, ValueError):
        raise ValueError("invalid public address") from None
    if value != canonical:
        raise ValueError("invalid public address")
    return canonical


def _canonical_terms(value):
    if type(value) is not dict:
        raise ValueError("invalid public funding request")
    try:
        parsed = terms_from_dict(value)
        canonical = terms_to_dict(parsed)
        if encode(canonical) != encode(value):
            raise ValueError("invalid public funding request")
    except Exception:
        raise ValueError("invalid public funding request") from None
    return parsed, canonical


def _canonical_public_record(value, *, expected_buyer=None, expected_meter=None):
    """Validate and rebuild one exact public claim without retaining caller-owned objects."""
    try:
        if type(value) is not dict or set(value) != {"buyer", "meter", "envelope"}:
            raise ValueError
        buyer = _canonical_address(value["buyer"])
        meter = _canonical_address(value["meter"])
        if expected_buyer is not None and buyer != _canonical_address(expected_buyer):
            raise ValueError
        if expected_meter is not None and meter != _canonical_address(expected_meter):
            raise ValueError
        envelope_data = value["envelope"]
        if type(envelope_data) is not dict:
            raise ValueError
        envelope = envelope_from_dict(envelope_data)
        canonical_envelope = envelope_to_dict(envelope)
        if (encode(canonical_envelope) != encode(envelope_data)
                or len(envelope.encrypted) != FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES):
            raise ValueError
        canonical = {"buyer": buyer, "meter": meter, "envelope": canonical_envelope}
        if encode(canonical) != encode(value):
            raise ValueError
        return canonical
    except Exception:
        raise ValueError("invalid public claim") from None


def _prekey_failure_codes():
    # These sets are finite categories emitted by the measured child. Keep the
    # controller and buyer's accepted pre-key diagnostics aligned.
    from private_isolation import MAPPING_FAILURES, SOCKET_FAILURES

    return _PREKEY_FAILURES | MAPPING_FAILURES | SOCKET_FAILURES


def _watch_paths(root):
    """Return the fixed per-job and guest-local trees, rejecting incomplete scope."""
    try:
        if not isinstance(GUEST_WATCH_ROOTS, tuple) or not GUEST_WATCH_ROOTS:
            raise ValueError
        roots = (Path(root), *GUEST_WATCH_ROOTS)
        if (any(not isinstance(path, Path) or not path.is_absolute() for path in roots)
                or len(set(roots)) != len(roots)):
            raise ValueError
        return roots
    except (TypeError, ValueError, OSError):
        raise ValueError("scratch watch roots are unavailable") from None


def _start_scratch_watches(root, guards):
    paths = _watch_paths(root)
    snapshots = []
    try:
        for path in paths:
            guard = ScratchMutationGuard(path)
            guards.append((guard, path, None))
            guard.start()
            guard.check_clean()
            baseline = scratch_digest(path)
            guard.check_clean()
            guards[-1] = (guard, path, baseline)
            snapshots.append((path, baseline))
        for guard, _path, _baseline in guards:
            guard.check_clean()
    except BaseException:
        raise ValueError("scratch mutation guard setup failed") from None
    if len(snapshots) != len(paths):
        raise ValueError("scratch mutation guard setup failed")
    return tuple(snapshots)


def _rescan_scratch_watches(guards, baseline):
    if not guards or len(guards) != len(baseline):
        raise ValueError("scratch mutation guard is unavailable")
    unchanged = True
    for (guard, path, saved), (expected_path, expected_digest) in zip(guards, baseline, strict=True):
        if path != expected_path or saved != expected_digest:
            raise ValueError("scratch mutation guard is unavailable")
        guard.check_clean()
        current = scratch_digest(path)
        guard.check_clean()
        unchanged = unchanged and current == expected_digest
    if not unchanged:
        raise ValueError("scratch mutation detected")


def validate_hello(req):
    fields = {"challenge", "runtime", "max_tokens", "transport"}
    if (set(req) not in (fields, fields | {"batch_size"})
            or req["transport"] != PRIVATE_TRANSPORT_VERSION
            or ("batch_size" in req and (type(req["batch_size"]) is not int
                or req["batch_size"] != 2 or req["max_tokens"] != 32))
            or not HEX.fullmatch(req["challenge"])
            or not re.fullmatch("sha256:[0-9a-f]{64}", req["runtime"])
            or type(req["max_tokens"]) is not int or req["max_tokens"] not in (32, 128)):
        raise ValueError("unsupported profile")


def check_funding(raw, terms, buyer):
    terms, _canonical = _canonical_terms(terms)
    buyer = _canonical_address(buyer)
    expected = abi(["(address,address,bytes32,uint64,uint32[4],uint8)",
                    "address", "uint128", "uint128", "bool"],
                   [terms.as_tuple(), buyer, 10_000, 0, False])
    if raw != expected:
        raise ValueError("unfunded or inactive channel")


class UnfundedChannel(ValueError):
    """The fixed contract returned its exact all-zero state for this channel."""


def confirm_funding(request, broker, lease):
    if type(request) is not dict or set(request) != {"funding", "terms", "buyer"}:
        raise ValueError("invalid public funding request")
    try:
        funding = request["funding"]
        if type(funding) is not str or not HEX.fullmatch(funding):
            raise ValueError
        buyer = _canonical_address(request["buyer"])
        _terms, terms = _canonical_terms(request["terms"])
    except Exception:
        raise ValueError("invalid public funding request") from None
    # Only the public channel identifier crosses the fixed service boundary.
    raw = broker.funding(lease, bytes.fromhex(funding))
    if type(raw) is bytes and len(raw) == 416 and raw == bytes(416):
        raise UnfundedChannel("unfunded or inactive channel")
    check_funding(raw, terms, buyer)


def child_env(root):
    env = {key: os.environ[key] for key in ("PATH", "LD_LIBRARY_PATH") if key in os.environ}
    env.update(HOME=str(root), TMPDIR=str(root), VLLM_USE_V1="0", CUDA_VISIBLE_DEVICES="0",
               GLOO_SOCKET_IFNAME="lo", VLLM_HOST_IP="127.0.0.1",
               NCCL_SOCKET_IFNAME="=lo", NCCL_IB_DISABLE="1",
               HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", HF_DATASETS_OFFLINE="1",
               VLLM_NO_USAGE_STATS="1", DO_NOT_TRACK="1", TOKENIZERS_PARALLELISM="false")
    for key in ("HF_HOME", "XDG_CACHE_HOME", "VLLM_CACHE_ROOT", "TRITON_CACHE_DIR",
                "TORCHINDUCTOR_CACHE_DIR", "CUDA_CACHE_PATH"):
        env[key] = str(root / key)
    return env


@contextlib.contextmanager
def child(path, *, on_failure=None):
    """A job may be published only after the process and its scratch space are gone."""
    baseline = None
    failure = "reap"
    root = None
    guards = []
    tmp_guard = None
    try:
        with tempfile.TemporaryDirectory(prefix="compute-") as root:
            proc = None
            try:
                with _process(path, root) as (src, dst, proc):
                    def checkpoint():
                        nonlocal baseline, failure, tmp_guard
                        if baseline is not None:
                            raise RuntimeError("duplicate scratch checkpoint")
                        if guards or tmp_guard is not None:
                            raise RuntimeError("duplicate scratch guard")
                        failure = "watch"
                        tmp_guard = TmpEntryMutationGuard(TMP_ENTRY_WATCH_ROOT)
                        tmp_guard.start()
                        tmp_guard.check_clean()
                        pending_baseline = _start_scratch_watches(Path(root), guards)
                        tmp_guard.check_clean()
                        baseline = pending_baseline
                        failure = "reap"
                        return proc

                    yield src, dst, checkpoint
            except subprocess.TimeoutExpired:
                failure = "timeout"
                raise
            finally:
                if proc is not None and proc.returncode is not None and baseline is not None:
                    failure = "rescan"
                    try:
                        if tmp_guard is None:
                            raise ValueError("scratch mutation guard is unavailable")
                        tmp_guard.check_clean()
                        _rescan_scratch_watches(guards, baseline)
                        tmp_guard.check_clean()
                        failure = None
                    except BaseException:
                        failure = "changed"
                for guard, _guard_root, _guard_baseline in reversed(guards):
                    try:
                        guard.close()
                    except BaseException:
                        if failure is None:
                            failure = "cleanup"
                if tmp_guard is not None:
                    try:
                        tmp_guard.check_clean()
                    except BaseException:
                        if failure is None:
                            failure = "changed"
                    try:
                        tmp_guard.close()
                    except BaseException:
                        if failure is None:
                            failure = "cleanup"
    finally:
        if root is not None:
            try:
                os.lstat(root)
            except FileNotFoundError:
                removed = True
            except OSError:
                removed = False
            else:
                removed = False
            if failure or not removed:
                # Failure details are available only to a no-order probe.
                result = None
                try:
                    if on_failure is not None:
                        result = on_failure(failure if removed else "cleanup")
                finally:
                    code = result if type(result) is int and result in _LIFECYCLE_CODES else 1
                    os._exit(code)


@contextlib.contextmanager
def _process(path, root):
    with contextlib.ExitStack() as stack:
        reader, writer = os.pipe()
        output, outbound = os.pipe()
        src = stack.enter_context(os.fdopen(output, "rb", buffering=0))
        dst = stack.enter_context(os.fdopen(writer, "wb", buffering=0))
        try:
            proc = subprocess.Popen(
                [sys.executable, "-I", "-B", "-u", "/opt/timp/private_compute.py",
                 str(reader), str(outbound), path],
                env=child_env(Path(root)), cwd=root, close_fds=True, pass_fds=(reader, outbound),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            os.close(reader)
            os.close(outbound)
        try:
            yield src, dst, proc
        finally:
            dst.close()
            try:
                # CUDA teardown may outlast the old three-second grace period.
                # Keep the slot occupied until the kernel reports the exit.
                proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=30)


class DeliveryQueue:
    """Retain public claims until expiry, including after a collector disconnect.

    Only an independently fsynced outbox is durable. Polls do not consume or
    delete anything, so a competing collector cannot suppress delivery.
    """
    def __init__(self):
        self.records = {}
        self.condition = threading.Condition()

    def _expire(self, now):
        self.records = {k: r for k, r in self.records.items()
                        if r["envelope"]["valid_until"] > now}

    def put(self, record):
        record = _canonical_public_record(record)
        with self.condition:
            self._expire(time.time())
            if len(self.records) >= 64:
                raise RuntimeError("queue full")
            self.records[digest(b"public-claim", record).hex()] = record
            self.condition.notify_all()

    def next(self, seen, *, timeout=15, now=None):
        if not isinstance(seen, list) or len(seen) > 64 or not all(HEX.fullmatch(v) for v in seen):
            raise ValueError("invalid collector request")
        deadline = time.monotonic() + timeout
        with self.condition:
            while True:
                self._expire(time.time() if now is None else now)
                for key, record in self.records.items():
                    if key not in seen:
                        return record
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self.condition.wait(remaining)


def waiting(src, seconds, limit=MAX_FRAME):
    if not select.select([src], [], [], seconds)[0]:
        raise TimeoutError
    return receive(src, limit)


def relay(peer, src, dst, meter, buyer):
    # A broken connection after authorization is not a cancellation. Explicit
    # cancellation stops the child before a final claim, never bills a partial.
    deadline = time.monotonic() + 120
    connected = True
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        ready = ([peer] if connected and peer.pending() else
                 select.select([src, peer] if connected else [src], [], [], remaining)[0])
        if connected and peer in ready:
            try:
                if encode(receive(peer, 128)) == encode({"cancel": True}):
                    with contextlib.suppress(BrokenPipeError):
                        send(dst, {"cancel": True})
                    return None
                raise ValueError("unexpected control frame")
            except (EOFError, OSError):
                connected = False
        if src not in ready:
            continue
        frame = receive(src)
        final = "envelope" in frame
        if final:
            canonical = _canonical_public_record(
                frame, expected_buyer=buyer, expected_meter=meter)
            return canonical
        validate_private_ciphertext(frame, "delta")
        if connected:
            try:
                send(peer, frame)
            except OSError:
                connected = False


def await_admission(peer, src):
    """Never reuse this workload if a setup process may have survived."""
    admitted = False
    try:
        first = waiting(src, 300)
        if "failure" in first:
            if (type(first) is not dict or set(first) != {"failure"}
                    or type(first["failure"]) is not str
                    or first["failure"] not in _prekey_failure_codes()):
                raise ValueError("invalid child failure frame")
            send(peer, {"failure": first["failure"]})
            return
        if first != {"stage": "warm"}:
            raise ValueError("engine not ready")
        second = waiting(src, 30)
        if "failure" in second:
            if (type(second) is not dict or set(second) != {"failure"}
                    or type(second["failure"]) is not str
                    or second["failure"] not in _prekey_failure_codes()):
                raise ValueError("invalid child failure frame")
            send(peer, {"failure": second["failure"]})
            return
        if set(second) != {"identity"} or not isinstance(second["identity"], dict):
            raise ValueError("missing identity")
        admitted = True
        return second["identity"]
    finally:
        # The controller is the container entrypoint. Exiting terminates
        # the workload, including any residual setup helpers.
        if not admitted:
            os._exit(1)


def order(server, peer, hello):
    from qwen_gpu import collect

    try:
        validate_hello(hello)
    except (ValueError, TypeError):
        send(peer, {"rejected": "unsupported_profile"})
        return
    if not server.broker.available():
        send(peer, {"rejected": "launch"})
        return
    if not SLOTS.acquire(blocking=False):
        raise RuntimeError("capacity")
    stage = "launch"
    probe_only = False

    def probe_failure(reason):
        if probe_only:
            peer.settimeout(2)
            send(peer, {"probe": reason})

    try:
        with contextlib.ExitStack() as scope:
            # Avoid overlapping the two independent vLLM memory profilers.
            with WARMUP:
                src, dst, checkpoint = scope.enter_context(child(server.model_path, on_failure=probe_failure))
                send(dst, dict(hello, der=server.der.hex()))
                h = await_admission(peer, src)
                proc = checkpoint()
            stage = "attest"
            with ATTEST:
                evidence = collect(gpu_nonce(h))
                lease, proof = server.broker.google(bound_challenge(h, evidence))
            bundle = dict(identity=h, gpu=evidence, google=proof)
            send(dst, bundle)
            send(peer, bundle)
            stage = "order"
            request = receive(peer, MAX_FUNDING_REQUEST_BYTES)
            if request == {"probe": "finish"}:
                # This branch is mutually exclusive with private order handling.
                probe_only = True
                send(dst, request)
                scope.close()
                if proc.returncode != 0:
                    raise RuntimeError("probe child did not exit cleanly")
                send(peer, {"probe": "closed"})
                return
            stage = "funding"
            funding = validate_funding(request, h["meter"])
            try:
                confirm_funding(funding, server.broker, lease)
            except UnfundedChannel:
                # Do not disclose even the public request to the child when
                # the channel does not exist. Reuse only the no-order closing
                # probe and expose the refusal after process/scratch cleanup.
                send(dst, {"probe": "finish"})
                scope.close()
                if proc.returncode != 0:
                    raise RuntimeError("unfunded channel child did not close cleanly")
                send(peer, {"rejected": "unfunded_channel"})
                return
            send(dst, funding)
            acknowledgment = waiting(src, 30, MAX_FUNDING_ACK_BYTES)
            verify_funding_ack(acknowledgment, funding, digest(b"proof", bundle), h["signer"])
            send(peer, acknowledgment)
            stage = "order"
            request = receive(peer, PRIVATE_ORDER_FRAME_LIMIT)
            validate_private_ciphertext(request, "sealed")
            send(dst, request)
            stage = "inference"
            record = relay(peer, src, dst, h["meter"], funding["buyer"])
        if record is None:
            # Child has exited and no claim was queued for this one-use job.
            send(peer, {"cancelled": True})
        else:
            if proc.returncode != 0:
                raise RuntimeError("incomplete job")
            server.deliveries.put(record)
            with contextlib.suppress(OSError):
                send(peer, {"envelope": record["envelope"]})
    except Exception:
        with contextlib.suppress(OSError):
            send(peer, {"rejected": stage})
    finally:
        SLOTS.release()


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        with self.server.context.wrap_socket(self.request, server_side=True) as peer:
            req = receive(peer, 8192)
            peer.settimeout(240)
            if req == {"health": True}:
                send(peer, {"ready": self.server.broker.available()})
            elif set(req) == {"pull"}:
                send(peer, {"record": self.server.deliveries.next(req["pull"])})
            else:
                order(self.server, peer, req)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def handle_error(self, *_):
        pass


def start(server):
    try:
        from qwen_stage import stage_model
    except BaseException:
        raise SystemExit(_STARTUP_MODEL) from None
    try:
        from private_model_controls import run as check_artifacts
    except BaseException:
        raise SystemExit(_STARTUP_ARTIFACTS) from None

    try:
        server.model_path = stage_model()
    except BaseException:
        raise SystemExit(_STARTUP_MODEL) from None
    try:
        if os.getresuid() != (10001,) * 3:
            raise PermissionError
        if check_artifacts(server.model_path) != ["M02", "M03", "M04", "M05", "M06", "M07", "M10"]:
            raise ValueError("missing boot controls")
    except BaseException:
        raise SystemExit(_STARTUP_ARTIFACTS) from None
    # A single helper owns a finite pool of unused service sockets. It starts
    # before TLS keys or inference children exist and is never respawned.
    try:
        from private_broker import launch
        from private_serving_filter import install_serving_policy
        with launch() as broker:
            install_serving_policy(server.socket)
            broker.require_alive()
            server.broker = broker
            _start_locked(server)
    except Exception:
        raise SystemExit(_STARTUP_EGRESS) from None


def _start_locked(server):
    # Keep synthetic authorizations and test keys out of the serving process.
    # The bound socket is neither listening nor inherited by the rehearsal.
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-u", "/opt/timp/private_boot.py", server.model_path],
            close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=540, check=True)
    except subprocess.TimeoutExpired:
        raise SystemExit(_STARTUP_HELPER_TIMEOUT) from None
    except subprocess.CalledProcessError as exc:
        code = exc.returncode if type(exc.returncode) is int and exc.returncode in _LIFECYCLE_CODES else None
        raise SystemExit(code if code is not None else _STARTUP_HELPER) from None
    except BaseException:
        raise SystemExit(_STARTUP_HELPER) from None
    try:
        from private_boot import validate_fingerprints

        match = re.fullmatch(rb"passed ([0-9a-f]{64}) ([0-9a-f]{64}) ([0-9a-f]{64})\n",
                             result.stdout)
        if match is None:
            raise ValueError
        fingerprints = validate_fingerprints({
            case: value.decode("ascii")
            for case, value in zip(("P05", "P06", "P07"), match.groups(), strict=True)
        })
    except BaseException:
        raise SystemExit(_STARTUP_HELPER) from None
    try:
        server.broker.require_alive()
        server.context, server.der = server_context(boot_fingerprints=fingerprints)
        server.deliveries = DeliveryQueue()
        server.server_activate()
    except BaseException:
        raise SystemExit(_STARTUP_SETUP) from None
    server.serve_forever()


def main():
    os.umask(0o077)
    with open(os.devnull, "r+b") as sink:
        for fd in (0, 1, 2):
            os.dup2(sink.fileno(), fd)
    if sys.argv[1:] or os.geteuid() != 0:
        raise SystemExit(_STARTUP_SETUP)
    try:
        server = Server(("", 22), Handler, bind_and_activate=False)
    except BaseException:
        raise SystemExit(_STARTUP_SETUP) from None
    with server:
        try:
            server.server_bind()
        except BaseException:
            raise SystemExit(_STARTUP_SETUP) from None
        start(server)


if __name__ == "__main__":
    main()
