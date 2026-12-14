"""Strict buyer for the isolated Base Sepolia qualification route.

Proof, channel and request stay on one connection. An independent collector
and keeper can settle without this client or access to its encrypted archive.
"""
import contextlib
import os
from pathlib import Path
import secrets
import socket
import stat
import time
from typing import NamedTuple

from nacl.exceptions import CryptoError
from nacl.public import SealedBox
from web3 import Web3

from private_events import read_logs

from private_attestation import (
    appraise_private, bound_settings, run_private_negative_controls,
    _select_historical_settings,
    _require_expected_ueid, _validate_expected_ueid, _verified_claims,
)
from private_release import require_guest_os_version, require_release
from private_instance_pin import require_signed_instance, validate_expected_instance
from private_engine import historical_profile, profile, validate_chat
from private_isolation import MAPPING_FAILURES, SOCKET_FAILURES
from private_receipt import CHAIN_ID, CONTRACT, DEPOSIT, RATES, SELLER, Session
from private_transport import (PRIVATE_DELTA_MAX_FRAGMENTS, PRIVATE_TRANSPORT_VERSION,
                               client_context, decode,
                               decrypt_delta, receive, seal_private_order, send)
from private_funding import (MAX_FUNDING_ACK_BYTES, MAX_FUNDING_REQUEST_BYTES,
                             funding_request, validate_funding,
                             verify_funding_ack)
from private_gpu_policy import GPUReview, verify as verify_nvidia
from qwen_buyer import MODEL
from qwen_link import check_policy, digest, encode, session
from timp.wire import (ChannelTerms, JobVoucher, address_from_privkey, channel_id,
                       domain_separator, envelope_from_dict, sign_voucher,
                       terms_to_dict, voucher_from_dict, voucher_to_dict)
import verify


@contextlib.contextmanager
def connect():
    with socket.create_connection(("127.0.0.1", 23491), timeout=15) as sock:
        with client_context().wrap_socket(sock) as peer:
            peer.settimeout(480)
            yield peer


def _directory(root: Path):
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("unsafe buyer directory")


def archive(root, auth, reader):
    _directory(root)
    sealed = SealedBox(reader.public_key).encrypt(encode(auth))
    fd = os.open(root/"approval.sealed", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(sealed)
        f.flush()
        os.fsync(f.fileno())
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def restore(root, reader):
    _directory(root)
    with os.fdopen(os.open(root/"approval.sealed", os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
        return decode(SealedBox(reader).decrypt(f.read(4 * 1024 * 1024)))


class StartupError(RuntimeError):
    """Fixed pre-key failure category."""


class _BuyerApprovalContext(NamedTuple):
    """Immutable buyer-only pins for one freshly appraised live execution."""

    runtime: str
    limit: int
    batch_size: int
    profile: bytes
    tls_der: bytes
    proof_ref: bytes
    challenge: bytes


def prove(peer, runtime, limit, *, revoked=(), controls=False, batch_size=1,
          expected_ueid=None, expected_instance=None, _gpu_review=None):
    expected_ueid = _validate_expected_ueid(expected_ueid)
    expected_instance = validate_expected_instance(expected_instance)
    if _gpu_review is not None and (
        type(_gpu_review) is not GPUReview or _gpu_review != GPUReview()
        or expected_instance is None or controls is not True or limit != 128 or batch_size != 1
    ):
        raise ValueError("GPU review requires a fresh record and pinned single proof with controls")
    approved = profile(limit, batch_size=batch_size)
    require_release(runtime, MODEL, approved)
    challenge = secrets.token_bytes(32)
    tls = peer.getpeercert(binary_form=True)
    hello = {"challenge": challenge.hex(), "runtime": runtime, "max_tokens": limit,
             "transport": PRIVATE_TRANSPORT_VERSION}
    if batch_size == 2:
        hello["batch_size"] = 2
    send(peer, hello)
    bundle = receive(peer)
    if "failure" in bundle and bundle["failure"] in MAPPING_FAILURES | SOCKET_FAILURES | {
        "inherited_socket", "writable_file", "writable_device", "standard_streams",
        "before_warmup", "init_local_rank", "release_cpu_groups", "startup", "warmup", "sampling_params", "validate_sampling", "guarded",
        "model_directory", "generate_chat", "from_pretrained", "isolate",
        "require_child_identity", "audit_inherited_fds", "audit_shared_file_mappings",
        "install_filter", "load_libseccomp", "resolve_syscall", "add_rule", "check_restrictions", "keys"
    }:
        raise StartupError(bundle["failure"])
    if "rejected" in bundle:
        stage = bundle["rejected"]
        if stage in ("launch", "isolate", "attest"):
            raise RuntimeError("worker rejected " + stage)
        raise ValueError("no proof")
    jwks = verify.fetch_google_jwks()
    local = {}

    def appraise_nvidia(evidence, nonce):
        if _gpu_review is None:
            local.update(verify_nvidia(evidence, nonce))
        else:
            _gpu_review.proof_sha256 = digest(b"proof", bundle).hex()
            local.update(verify_nvidia(evidence, nonce, _review=_gpu_review))
        return local

    execution = appraise_private(bundle, challenge, runtime, approved, tls, jwks,
                                 appraise_nvidia, revoked=revoked,
                                 expected_ueid=expected_ueid)
    # The local approval can be withdrawn while the remote proof is in flight.
    require_release(runtime, MODEL, approved)
    execution._expected_gpu_ueid = expected_ueid
    claims = _verified_claims(bundle, jwks)
    require_guest_os_version(claims)
    if expected_instance is not None:
        require_signed_instance(claims, expected_instance)
    execution._expected_instance = expected_instance
    # Keep the socket only on the in-memory approved execution. The sealed
    # archive contains public proof data, never a live socket or descriptor.
    execution._approval_peer = peer
    execution._buyer_approval_context = _BuyerApprovalContext(
        runtime, limit, batch_size, encode(approved), bytes(tls), digest(b"proof", bundle), challenge)
    rejected = []
    if controls:
        rejected = run_private_negative_controls(bundle, challenge, runtime, approved, tls,
                                                 jwks, local, revoked=revoked)
    return execution, dict(proof=bundle, challenge=challenge.hex(), tls=tls.hex(),
                           checked_at=int(time.time()), google_public_keys=jwks,
                           gpu_appraisal=local, rejected=rejected)


def authorize(execution, chat, buyer, reader):
    salt, channel_salt = secrets.token_bytes(32), secrets.token_bytes(32)
    terms = ChannelTerms(SELLER, execution.meter, bytes(reader.public_key),
                         int(time.time()) + 900, RATES)
    address = address_from_privkey(buyer)
    channel = channel_id(CHAIN_ID, CONTRACT, address, channel_salt, terms, DEPOSIT)
    voucher = JobVoucher(channel, execution.job(chat, salt), DEPOSIT, terms.deadline-60)
    sig = sign_voucher(buyer, domain_separator(CHAIN_ID, CONTRACT), voucher)
    payload = dict(chat=chat, salt=salt.hex(), terms=terms_to_dict(terms),
                   voucher=voucher_to_dict(voucher), voucher_sig=sig.hex(), settings=execution.settings,
                   buyer=address, channel_salt=channel_salt.hex(), deposit=DEPOSIT)
    execution._preflight(payload)
    return payload, terms, channel_salt


def finish(peer, execution, payload, reader, *, frame_observer=None):
    voucher = voucher_from_dict(payload["voucher"])
    parts = []
    while True:
        frame = receive(peer)
        if frame_observer is not None:
            frame_observer.observe(frame)
        if set(frame) == {"envelope"}:
            env = envelope_from_dict(frame["envelope"])
            if not 0 < execution.check(payload, env) <= voucher.ceiling:
                raise ValueError("charge outside buyer approval")
            result = execution.recover(payload, env, reader)
            if "".join(parts) != result["content"]:
                raise ValueError("stream differs from signed result")
            return result, env
        if len(parts) >= PRIVATE_DELTA_MAX_FRAGMENTS:
            raise ValueError("stream exceeded frame budget")
        parts.append(decrypt_delta(frame, voucher.job, len(parts), reader, execution.signer))


def cancel(peer, execution=None, payload=None, reader=None):
    send(peer, {"cancel": True})
    # Authenticated fragments may already be in flight. Discard their
    # contents and require the controller's explicit post-exit acknowledgment.
    # A final result or a close still requires chain reconciliation.
    for index in range(PRIVATE_DELTA_MAX_FRAGMENTS + 1):
        frame = receive(peer)
        if encode(frame) == encode({"cancelled": True}):
            return
        if index == PRIVATE_DELTA_MAX_FRAGMENTS or execution is None or set(frame) != {"delta"}:
            raise ValueError("cancellation unconfirmed")
        job = voucher_from_dict(payload["voucher"]).job
        decrypt_delta(frame, job, index, reader, execution.signer)
    raise ValueError("cancellation unconfirmed")


def cancel_after_first_delta_stream(peer, execution, payload, reader, *, frame_observer):
    """Authenticate and scan one synthetic delta before requesting cancellation.

    The worker may already have queued later encrypted deltas by the time it
    receives the cancel request. Authenticate and discard those in order until
    the worker's post-exit acknowledgment arrives. Plaintext is never returned.
    """
    if (execution is None or type(payload) is not dict or reader is None
            or frame_observer is None or not callable(getattr(frame_observer, "observe", None))):
        raise ValueError("cancellation unconfirmed")
    try:
        job = voucher_from_dict(payload["voucher"]).job
        frame = receive(peer)
        if type(frame) is not dict or set(frame) != {"delta"}:
            raise ValueError("cancellation unconfirmed")
        frame_observer.observe(frame)
        first_delta = decrypt_delta(frame, job, 0, reader, execution.signer)
        if not first_delta:
            raise ValueError("cancellation unconfirmed")
        send(peer, {"cancel": True})
        count = 1
        while True:
            frame = receive(peer)
            if type(frame) is dict and set(frame) == {"cancelled"} and frame["cancelled"] is True:
                return {"cancelled": True, "authenticated_deltas": count}
            if count >= PRIVATE_DELTA_MAX_FRAGMENTS or type(frame) is not dict or set(frame) != {"delta"}:
                raise ValueError("cancellation unconfirmed")
            frame_observer.observe(frame)
            decrypt_delta(frame, job, count, reader, execution.signer)
            count += 1
    except (EOFError, CryptoError) as exc:
        raise ValueError("cancellation unconfirmed") from exc


def _check_live_approval(peer, execution, auth, revoked, expected_ueid=None,
                         expected_instance=None):
    context = getattr(execution, "_buyer_approval_context", None)
    if (type(context) is not _BuyerApprovalContext
            or type(context.runtime) is not str
            or type(context.limit) is not int
            or type(context.batch_size) is not int
            or type(context.profile) is not bytes
            or type(context.tls_der) is not bytes
            or type(context.proof_ref) is not bytes
            or type(context.challenge) is not bytes):
        raise ValueError("buyer-local approval context is missing")
    try:
        if (context.limit not in (32, 128) or context.batch_size not in (1, 2)
                or len(context.proof_ref) != 32 or len(context.challenge) != 32):
            raise ValueError("buyer-local approval context is malformed")
        approved = profile(context.limit, batch_size=context.batch_size)
        if encode(approved) != context.profile:
            raise ValueError("buyer-local approval profile changed")
        identity = auth["proof"]["identity"]
        identity_settings = identity.get("settings")
        if not isinstance(identity_settings, dict):
            raise ValueError("buyer-local approval settings are missing")
        if (identity.get("runtime") != context.runtime
                or identity.get("challenge") != context.challenge.hex()
                or auth.get("challenge") != context.challenge.hex()
                or encode(identity_settings.get("profile")) != context.profile
                or auth.get("tls") != context.tls_der.hex()
                or digest(b"proof", auth["proof"]) != context.proof_ref
                or execution.attestation_ref != context.proof_ref
                or execution.runtime_id != bytes.fromhex(context.runtime.removeprefix("sha256:"))
                or execution.max_tokens != context.limit
                or type(getattr(execution, "_paired", None)) is not bool
                or execution._paired != (context.batch_size == 2)):
            raise ValueError("buyer-local approval request or proof changed")
        expected_settings = bound_settings(
            approved, context.tls_der, identity_settings["generation"])
        if (encode(identity_settings) != encode(expected_settings)
                or encode(execution.settings) != encode(expected_settings)):
            raise ValueError("buyer-local approval settings differ from current policy")
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("buyer-local approval context or settings changed") from exc
    require_release(context.runtime, MODEL, approved)
    if (identity.get("model") != MODEL
            or getattr(execution, "model_id", None) != bytes.fromhex(MODEL.removeprefix("sha256:"))):
        raise ValueError("live model differs from the approved buyer release")
    if getattr(execution, "_approval_peer", None) is not peer:
        raise ValueError("purchase must use the same TLS connection as approval")
    remote = peer.getpeercert(binary_form=True)
    if remote != context.tls_der:
        raise ValueError("connection or approval changed")
    now = time.time()
    if not 0 <= now - auth["checked_at"] < 210:
        raise ValueError("approval expired")
    requested_ueid = _validate_expected_ueid(expected_ueid)
    requested_instance = validate_expected_instance(expected_instance)
    approved_ueid = getattr(execution, "_expected_gpu_ueid", None)
    if requested_ueid != approved_ueid:
        raise ValueError("buyer GPU UEID policy does not match the approved proof")
    approved_instance = getattr(execution, "_expected_instance", None)
    if requested_instance != approved_instance:
        raise ValueError("buyer GCE instance pin does not match the approved proof")
    if approved_ueid is not None:
        _require_expected_ueid(auth.get("gpu_appraisal"), approved_ueid)
    claims = verify.verify_google_token(auth["proof"]["google"]["token"],
                                        jwks=auth["google_public_keys"])
    require_guest_os_version(claims)
    require_signed_instance(claims, approved_instance)
    # Reapply the supplied local denylist against the already appraised signed
    # evidence. NVAT has run once during prove; purchase does not repeat it.
    from private_attestation import _check_revocations, _gpu_claim
    signed_gpu = _gpu_claim(claims)
    _require_expected_ueid(signed_gpu, approved_ueid)
    _check_revocations(identity, auth["proof"]["gpu"], signed_gpu,
                       identity["settings"]["generation"], revoked)


def purchase(peer, approved, chat, chain, buyer, reader, root, *, action="complete", revoked=(),
             frame_observer=None, expected_ueid=None, expected_instance=None,
             cancel_after_first_delta=False):
    if action not in ("complete", "disconnect", "cancel"):
        raise ValueError("unsupported order action")
    if cancel_after_first_delta and action != "cancel":
        raise ValueError("cancel-after-first-delta requires cancellation")
    if (cancel_after_first_delta
            and (frame_observer is None
                 or not callable(getattr(frame_observer, "observe", None)))):
        raise ValueError("cancel-after-first-delta requires a frame observer")
    execution, auth = approved
    normalized = validate_chat(chat, execution.max_tokens)
    if encode(chat) != encode(normalized):
        raise ValueError("request required normalization before approval")
    if chain.buyer != address_from_privkey(buyer) or chain.provider != SELLER:
        raise ValueError("unexpected participant")
    expected_ueid = _validate_expected_ueid(expected_ueid)
    expected_instance = validate_expected_instance(expected_instance)
    _check_live_approval(peer, execution, auth, revoked, expected_ueid, expected_instance)
    payload, terms, salt = authorize(execution, chat, buyer, reader)
    h = auth["proof"]["identity"]
    request = seal_private_order(payload, h["box"])
    if len(encode(request)) > 65536:
        raise ValueError("order too large")
    sealed_frame = encode(request)
    if frame_observer is not None:
        frame_observer.observe(decode(sealed_frame))

    # Prepare a detached public funding request from the already preflighted
    # order. The request has no chat, job, signature, salt or sealed payload.
    public_funding = validate_funding(funding_request(payload), h["meter"])
    funding_bytes = encode(public_funding)
    if len(funding_bytes) > MAX_FUNDING_REQUEST_BYTES:
        raise ValueError("funding request exceeds size limit")
    proof_ref = bytes(execution.attestation_ref)
    funding_meter = h["meter"]
    funding_signer = h["signer"]
    approval_context = execution._buyer_approval_context
    if execution.meter != funding_meter or execution.signer != funding_signer:
        raise ValueError("funding signer differs from the approved proof")

    auth = dict(auth, payload=payload, start_block=chain.w3.eth.block_number)
    auth_snapshot = encode(auth)

    def check_funding_context():
        """Reject local approval or request mutations during public funding."""
        try:
            canonical = validate_funding(funding_request(payload), funding_meter)
            unchanged = (
                execution._buyer_approval_context is approval_context
                and execution.attestation_ref == proof_ref
                and execution.meter == funding_meter
                and execution.signer == funding_signer
                and encode(auth) == auth_snapshot
                and encode(payload) == encode(auth["payload"])
                and encode(public_funding) == funding_bytes
                and encode(canonical) == funding_bytes
            )
        except Exception:
            raise ValueError("buyer funding context changed") from None
        if not unchanged:
            raise ValueError("buyer funding context changed")

    archive(root, auth, reader)
    voucher = voucher_from_dict(payload["voucher"])
    _check_live_approval(peer, execution, auth, revoked, expected_ueid, expected_instance)
    if chain.open(terms, salt, deposit=DEPOSIT) != voucher.channel:
        raise ValueError("channel mismatch")
    # Recheck after opening and before asking the controller to confirm this
    # exact public channel. Never retry an uncertain funding request.
    _check_live_approval(peer, execution, auth, revoked, expected_ueid, expected_instance)
    check_funding_context()
    send(peer, public_funding)
    funding_ack = receive(peer, MAX_FUNDING_ACK_BYTES)
    if encode(public_funding) != funding_bytes:
        raise ValueError("funding request changed while awaiting acknowledgment")
    verify_funding_ack(funding_ack, public_funding, proof_ref, funding_signer)

    # The acknowledgment proves only that the measured signer confirmed this
    # public funding tuple for this proof. Recheck the live approval and every
    # local snapshot before the sole sealed-order disclosure.
    _check_live_approval(peer, execution, auth, revoked, expected_ueid, expected_instance)
    check_funding_context()
    send(peer, decode(sealed_frame))
    if action == "disconnect":
        return None
    if action == "cancel":
        if cancel_after_first_delta:
            return cancel_after_first_delta_stream(peer, execution, payload, reader,
                                                   frame_observer=frame_observer)
        cancel(peer, execution, payload, reader)
        return None
    return finish(peer, execution, payload, reader, frame_observer=frame_observer)


class SettledButUnverified(ValueError):
    """Public settlement and successful private verification are separate facts."""

    def __init__(self, settlement):
        super().__init__("settled delivery failed buyer verification")
        self.settlement = settlement


def recover(chain, runtime, limit, reader, root, *, keeper, tx_hash=None, timeout=120,
            batch_size=1):
    """Historical authorization is anchored by the buyer voucher and job.

    Do not use the stored key snapshot to accept fresh work. Recompute the
    whole approval from trusted local policy, then verify the original
    signatures and delivery package against a canonical transaction.
    """
    return _recover_approved(chain, runtime, limit, reader, restore(root, reader),
                             keeper=keeper, tx_hash=tx_hash, timeout=timeout,
                             batch_size=batch_size)


def _recover_approved(chain, runtime, limit, reader, auth, *, keeper, tx_hash, timeout=120,
                      batch_size=1):
    """Recover against one in-memory snapshot, including during a historical audit."""
    payload, bundle = auth["payload"], auth["proof"]
    h = bundle["identity"]
    try:
        selected = historical_profile(
            h["settings"]["profile"], payload["settings"]["profile"], limit,
            batch_size=batch_size)
    except (KeyError, TypeError) as exc:
        raise ValueError("historical approval is missing its profile binding") from exc
    settings = _select_historical_settings(
        h, payload.get("settings"), selected, bytes.fromhex(auth["tls"]))
    check_policy(h, bytes.fromhex(auth["challenge"]), runtime, MODEL, settings)
    execution = session(bundle, session_factory=Session)
    voucher = voucher_from_dict(payload["voucher"])
    if chain.buyer != payload["buyer"] or chain.provider != SELLER:
        raise ValueError("recovery account mismatch")
    if not tx_hash:
        end = time.monotonic() + timeout
        while True:
            logs = read_logs(chain.contract.events.Delivered(), auth["start_block"],
                             int(chain.w3.eth.block_number),
                             {"channel": voucher.channel, "job": voucher.job})
            if len(logs) == 1:
                tx_hash = Web3.to_hex(logs[0]["transactionHash"])
                break
            if logs or time.monotonic() >= end:
                raise RuntimeError("no unique settled delivery")
            time.sleep(3)
    env = chain.recover(tx_hash, voucher.channel, voucher.job)
    settlement = dict(tx=tx_hash, amount=chain.amount, block=chain.block,
                      channel=voucher.channel.hex(), job=voucher.job.hex())
    try:
        if chain.w3.eth.get_transaction(tx_hash)["from"] != keeper:
            raise ValueError("unexpected keeper")
        if execution.check(payload, env, allow_expired=True) != chain.amount or chain.amount <= 0:
            raise ValueError("settled amount mismatch")
        result = execution.recover(payload, env, reader)
    except Exception:
        raise SettledButUnverified(settlement) from None
    return result, env, dict(settlement, model=MODEL, runtime=runtime,
                             attestation_ref=execution.attestation_ref.hex())
