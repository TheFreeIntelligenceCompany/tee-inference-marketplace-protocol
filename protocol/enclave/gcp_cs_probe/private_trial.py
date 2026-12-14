"""Synthetic-only driver for the IAP testbed. No production traffic or mainnet."""
import argparse
import base64
import binascii
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import select
import stat
import sys
import time
from collections.abc import Mapping
from datetime import datetime, timezone

from coincurve import PrivateKey
from nacl.public import PrivateKey as Reader
from nacl.exceptions import CryptoError

from private_client import SettledButUnverified, StartupError, connect, prove, purchase, recover, restore
from private_attestation import _revoked_values, _validate_expected_ueid
from private_instance_pin import validate_expected_instance
from private_engine import validate_chat
from private_receipt import SELLER
from private_frame_scan import PrivateFrameScanner
from private_transport import receive, send
from qwen_chain import Chain
from qwen_keeper import KEEPER
from qwen_link import digest, encode
from timp.wire import address_from_privkey, envelope_from_dict, envelope_to_dict, voucher_from_dict


MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_ARTIFACT_FILES = 4096
MAX_TREE_BYTES = 32 * 1024 * 1024
MAX_MARKERS = 16
MAX_MARKER_BYTES = 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_TEXT_BYTES = 16 * 1024 * 1024
MAX_BASE64_STRING_BYTES = 4 * 1024 * 1024
MAX_BASE64_DECODED_BYTES = 8 * 1024 * 1024
MAX_CLAIM_FIELDS = 4096
MAX_CLAIM_BYTES = 32 * 1024 * 1024
OBSERVER_WAIT_SECONDS = 90
_HEX_TEXT = re.compile(rb"[0-9a-fA-F]+\Z")
_BASE64_TEXT = re.compile(rb"[A-Za-z0-9+/_-]*={0,2}\Z")
_TRIAL_ID = re.compile(r"[1-9][0-9]{0,7}\Z", re.ASCII)
_TRIAL_CASES = ("typo", "one", "two", "leave", "cancel", "tool", "single", "paired")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
MAX_TLS_CERTIFICATE_BYTES = 1024 * 1024


def validate_trial_id(value):
    if value is None:
        return None
    if not isinstance(value, str) or _TRIAL_ID.fullmatch(value) is None:
        raise ValueError("invalid trial id")
    return value


def trial_archive_path(keys, case, trial_id=None):
    if not isinstance(case, str) or case not in _TRIAL_CASES:
        raise ValueError("unknown synthetic trial case")
    trial_id = validate_trial_id(trial_id)
    name = case if trial_id is None else f"trial-{trial_id}-{case}"
    return Path(keys) / name


def report(**observations):
    print(json.dumps(observations, sort_keys=True), flush=True)


def _required_boot_fingerprints(peer, auth):
    """Read validated boot digests only from the certificate approved by prove()."""
    try:
        certificate = peer.getpeercert(binary_form=True)
        if (type(certificate) is not bytes or not 0 < len(certificate)
                <= MAX_TLS_CERTIFICATE_BYTES):
            raise ValueError
        approved_tls = auth["tls"]
        if (type(approved_tls) is not str or len(approved_tls) != len(certificate) * 2
                or re.fullmatch(r"[0-9a-f]+", approved_tls, re.ASCII) is None
                or certificate.hex() != approved_tls):
            raise ValueError
        approved_hash = auth["proof"]["identity"]["settings"]["tls_sha256"]
        actual_hash = hashlib.sha256(certificate).hexdigest()
        if (type(approved_hash) is not str or _SHA256_HEX.fullmatch(approved_hash) is None
                or not secrets.compare_digest(actual_hash, approved_hash)):
            raise ValueError
        from private_transport import read_boot_fingerprints, validate_boot_fingerprints
        return validate_boot_fingerprints(read_boot_fingerprints(certificate))
    except Exception:
        raise ValueError("boot fingerprints rejected") from None


def _primary_clearance(args, expected_instance):
    """Load the pinned no-order record before buyer accounts or network use."""
    primary_typo = (getattr(args, "action", None) == "buy"
                    and getattr(args, "case", None) == "one"
                    and getattr(args, "typo", None) is not None)
    record = getattr(args, "no_order_record", None)
    record_sha256 = getattr(args, "no_order_sha256", None)
    if not primary_typo:
        if record is not None or record_sha256 is not None:
            raise ValueError("no-order clearance flags require the primary Typo purchase")
        return None
    if (not getattr(args, "wait_for_observer", False)
            or not getattr(args, "require_boot_fingerprints", False)
            or expected_instance is None):
        raise ValueError("primary Typo requires observer, boot-fingerprint and instance controls")
    if (not isinstance(record, Path) or str(record) in ("", ".")
            or type(record_sha256) is not str
            or _SHA256_HEX.fullmatch(record_sha256) is None):
        raise ValueError("primary Typo requires a valid no-order record and SHA-256 pin")
    try:
        from private_trial_gate import load_clearance, require_replacement
        clearance = load_clearance(record, record_sha256, expected_instance, args.runtime,
                                   buyer_root=args.keys)
    except Exception:
        raise ValueError("no-order clearance rejected") from None
    return (clearance, record, record_sha256, expected_instance,
            load_clearance, require_replacement)


def _replacement_digest(require_replacement, clearance, peer, approved,
                        expected_instance, runtime, revoked, expected_ueid):
    try:
        value = require_replacement(
            clearance, peer, approved, expected_instance, runtime,
            revoked=revoked, expected_ueid=expected_ueid,
        )
    except Exception:
        raise ValueError("no-order replacement rejected") from None
    if type(value) is not str or _SHA256_HEX.fullmatch(value) is None:
        raise ValueError("no-order replacement rejected")
    return value


def _recheck_primary_clearance(primary, args, peer, approved, revoked, expected_ueid):
    clearance, record, record_sha256, expected_instance, load_clearance, require_replacement = primary
    if validate_expected_instance(getattr(args, "expected_instance", None)) != expected_instance:
        raise ValueError("no-order replacement changed")
    try:
        latest = load_clearance(record, record_sha256, expected_instance, args.runtime,
                                buyer_root=args.keys)
        if encode(latest) != encode(clearance):
            raise ValueError
    except Exception:
        raise ValueError("no-order clearance changed") from None
    return _replacement_digest(require_replacement, latest, peer, approved,
                               expected_instance, args.runtime, revoked, expected_ueid)


def _wait_for_observer(timeout=OBSERVER_WAIT_SECONDS, *, fd=None):
    """Wait for the exact local synchronization line without echoing input."""
    try:
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or timeout <= 0):
            raise ValueError
        if fd is None:
            fd = sys.stdin.fileno()
        deadline = time.monotonic() + timeout
        expected = b"GO\n"
        received = bytearray()
        while len(received) < len(expected):
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise ValueError
            chunk = os.read(fd, 1)
            if not chunk:
                raise ValueError
            received.extend(chunk)
            if not expected.startswith(received):
                raise ValueError
        # Reject bytes already queued after the one permitted line. The
        # controller keeps stdin open after sending its signal.
        if select.select([fd], [], [], 0)[0] and os.read(fd, 1):
            raise ValueError
    except Exception:
        raise ValueError("observer signal rejected") from None
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def synthetic(case):
    if case in ("single", "paired"):
        return validate_chat({"messages": [{"role": "user",
                                             "content": "Reply with the first five prime numbers."}],
                              "tools": []}, 32)
    if case not in ("one", "two", "leave", "cancel", "tool"):
        raise ValueError("unknown synthetic case")
    marker = secrets.token_hex(16)
    chat = {"messages": [
        {"role": "system", "content": "Follow the requested format precisely. Answer concisely."},
        {"role": "user", "content": "Repeat only this code, without extra words. " + marker}
    ], "tools": []}
    if case == "tool":
        chat["messages"][-1]["content"] = "Call lookup with code " + marker
        chat["tools"].append({"type": "function", "function": {
            "name": "lookup", "description": "Look up the entry for one code.",
            "parameters": {"type": "object", "properties": {"code": {"type": "string"}},
                           "required": ["code"], "additionalProperties": False}}})
    return validate_chat(chat, 128)


def batch_size_for_case(case):
    return 2 if case == "paired" else 1


def limit_for_case(case):
    return 32 if case in ("typo", "single", "paired") else 128


def _marker_patterns(markers):
    """Build byte patterns for the supported synthetic marker encodings."""
    if (not isinstance(markers, (list, tuple)) or not 0 < len(markers) <= MAX_MARKERS
            or any(not isinstance(marker, str) or not marker for marker in markers)):
        raise ValueError("missing observation inputs")
    patterns = set()
    for marker in markers:
        try:
            raw = marker.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("invalid observation input") from None
        if not raw or len(raw) > MAX_MARKER_BYTES:
            raise ValueError("invalid observation input")
        forms = {raw, raw.upper(), raw.hex().encode("ascii"), raw.hex().upper().encode("ascii")}
        decoded = None
        if len(raw) % 2 == 0 and _HEX_TEXT.fullmatch(raw):
            try:
                decoded = bytes.fromhex(marker)
            except ValueError:
                decoded = None
        if decoded:
            forms.update((decoded, decoded.hex().encode("ascii"), decoded.hex().upper().encode("ascii")))
        # Trial markers may be represented as text or as the bytes decoded
        # from their hexadecimal form. Include all canonical base64 spellings.
        for source in (raw, raw.upper(), decoded):
            if source is None:
                continue
            for encoded in (base64.b64encode(source), base64.urlsafe_b64encode(source)):
                forms.add(encoded)
                forms.add(encoded.rstrip(b"="))
        patterns.update(form for form in forms if form)
    if not patterns or len(patterns) > MAX_MARKERS * 16:
        raise ValueError("invalid observation input")
    return tuple(sorted(patterns, key=len, reverse=True))


def _duplicate_json_field(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("invalid observation artifact")
        result[key] = value
    return result


def _finite_json_float(raw):
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("invalid observation artifact")
    return value


def _reject_json_constant(_raw):
    raise ValueError("invalid observation artifact")


class _ArtifactMarkerScanner:
    def __init__(self, patterns):
        self.patterns = patterns
        self.nodes = 0
        self.text_bytes = 0
        self.decoded_bytes = 0

    def contains(self, raw):
        if not isinstance(raw, bytes):
            raise ValueError("invalid observation artifact")
        return any(pattern in raw for pattern in self.patterns)

    def _base64_decoded(self, raw):
        if len(raw) < 16 or _BASE64_TEXT.fullmatch(raw) is None:
            return None
        if len(raw) % 4 == 1:
            return None
        if len(raw) > MAX_BASE64_STRING_BYTES:
            raise ValueError("observation scan work exceeded")
        padded = raw + b"=" * ((-len(raw)) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            try:
                decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
            except (binascii.Error, ValueError):
                return None
        standard = base64.b64encode(decoded)
        urlsafe = base64.urlsafe_b64encode(decoded)
        allowed = {standard, standard.rstrip(b"="), urlsafe, urlsafe.rstrip(b"=")}
        if raw not in allowed:
            return None
        self.decoded_bytes += len(decoded)
        if self.decoded_bytes > MAX_BASE64_DECODED_BYTES:
            raise ValueError("observation scan work exceeded")
        return decoded

    def _value(self, value, depth=0):
        if depth > MAX_JSON_DEPTH:
            raise ValueError("observation scan work exceeded")
        self.nodes += 1
        if self.nodes > MAX_JSON_NODES:
            raise ValueError("observation scan work exceeded")
        if isinstance(value, str):
            try:
                raw = value.encode("utf-8")
            except UnicodeEncodeError:
                raise ValueError("invalid observation artifact") from None
            self.text_bytes += len(raw)
            if self.text_bytes > MAX_JSON_TEXT_BYTES:
                raise ValueError("observation scan work exceeded")
            if self.contains(raw):
                return True
            decoded = self._base64_decoded(raw)
            return decoded is not None and self.contains(decoded)
        if isinstance(value, dict):
            found = False
            for key, child in value.items():
                if not isinstance(key, str):
                    raise ValueError("invalid observation artifact")
                found = self._value(key, depth + 1) or found
                found = self._value(child, depth + 1) or found
            return found
        if isinstance(value, list):
            if len(value) > MAX_JSON_NODES - self.nodes:
                raise ValueError("observation scan work exceeded")
            return any(self._value(child, depth + 1) for child in value)
        if value is None or isinstance(value, (bool, int)):
            return False
        if isinstance(value, float) and math.isfinite(value):
            return False
        raise ValueError("invalid observation artifact")

    def artifact(self, raw):
        if self.contains(raw):
            return True
        stripped = raw.lstrip()
        if not stripped.startswith((b"{", b"[")):
            return False
        try:
            value = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_duplicate_json_field,
                parse_float=_finite_json_float,
                parse_constant=_reject_json_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            raise ValueError("invalid observation artifact") from None
        return self._value(value)


def _scan_artifact_fields(fields, patterns):
    scanner = _ArtifactMarkerScanner(patterns)
    total = 0
    if not isinstance(fields, (list, tuple)) or not 0 < len(fields) <= MAX_CLAIM_FIELDS:
        raise ValueError("incomplete public observation")
    for index, field in enumerate(fields):
        if not isinstance(field, bytes) or len(field) > MAX_ARTIFACT_BYTES:
            raise ValueError("incomplete public observation")
        total += len(field)
        if total > MAX_CLAIM_BYTES:
            raise ValueError("incomplete public observation")
        matched = scanner.artifact(field) if index == 0 else scanner.contains(field)
        if matched:
            raise ValueError("private marker observed")


def flags(root, markers):
    """Scan local seller artifacts and return counts without exposing contents."""
    patterns = _marker_patterns(markers)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("missing observation inputs")
    scanner = _ArtifactMarkerScanner(patterns)
    checked = 0
    evidence_checked = 0
    total = 0
    try:
        for path in root.iterdir():
            if path.is_symlink():
                raise ValueError("unsafe observation path")
            if path.is_dir():
                raise ValueError("unsafe observation path")
            if checked >= MAX_ARTIFACT_FILES:
                raise ValueError("observation scan work exceeded")
            link_info = path.lstat()
            if not stat.S_ISREG(link_info.st_mode):
                raise ValueError("unsafe observation path")
            try:
                filename = os.fsencode(path.name)
            except UnicodeEncodeError:
                raise ValueError("unsafe observation path") from None
            if scanner.contains(filename):
                raise ValueError("private marker observed")
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(descriptor, "rb") as artifact:
                info = os.fstat(artifact.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("unsafe observation path")
                if info.st_size == 0 and path.name.endswith(".json.lock"):
                    checked += 1
                    continue
                if info.st_size <= 0 or info.st_size > MAX_ARTIFACT_BYTES:
                    raise ValueError("unsafe observation path")
                total += info.st_size
                if total > MAX_TREE_BYTES:
                    raise ValueError("observation scan work exceeded")
                raw = artifact.read(MAX_ARTIFACT_BYTES + 1)
                if len(raw) != info.st_size or not raw:
                    raise ValueError("unsafe observation path")
            if scanner.artifact(raw):
                raise ValueError("private marker observed")
            checked += 1
            evidence_checked += 1
    except OSError:
        raise ValueError("unsafe observation path") from None
    if not evidence_checked:
        raise ValueError("no observable files")
    return {"files_checked": checked, "markers": 0}


def scan_claim(chain, outbox, voucher, marker):
    """Compare a local synthetic marker against the canonical keeper submission."""
    from private_relay import status
    # status verifies the persisted claim against both contract events and
    # the transaction. The marker never enters any lookup argument.
    patterns = _marker_patterns([marker])
    public = status(outbox, channel=voucher.channel, job=voucher.job)
    if not isinstance(public, Mapping) or public.get("state") != "settled":
        raise ValueError("unconfirmed public observation")
    txid = public.get("tx")
    if not isinstance(txid, str) or re.fullmatch(r"0x[0-9a-fA-F]{64}", txid) is None:
        raise ValueError("incomplete public observation")
    tx = chain.w3.eth.get_transaction(txid)
    receipt = chain.w3.eth.get_transaction_receipt(txid)
    if not isinstance(tx, Mapping) or not isinstance(receipt, Mapping):
        raise ValueError("incomplete public observation")
    logs = receipt.get("logs")
    tx_hash = tx.get("hash")
    receipt_hash = receipt.get("transactionHash")
    status_code, calldata = receipt.get("status"), tx.get("input")
    if (not isinstance(tx_hash, bytes) or not isinstance(receipt_hash, bytes)
            or not isinstance(logs, list) or not logs or len(logs) > MAX_CLAIM_FIELDS
            or type(status_code) is not int or status_code != 1
            or not isinstance(calldata, bytes) or not calldata
            or tx_hash != bytes.fromhex(txid[2:]) or receipt_hash != tx_hash):
        raise ValueError("incomplete public observation")
    try:
        fields = [encode(public), calldata]
        if len(fields) > MAX_CLAIM_FIELDS:
            raise ValueError("incomplete public observation")
        for event in logs:
            if not isinstance(event, Mapping) or not isinstance(event.get("topics"), (list, tuple)):
                raise ValueError("incomplete public observation")
            data, topics = event.get("data"), event["topics"]
            if not isinstance(data, bytes) or any(not isinstance(topic, bytes) for topic in topics):
                raise ValueError("incomplete public observation")
            if len(fields) + 1 + len(topics) > MAX_CLAIM_FIELDS:
                raise ValueError("incomplete public observation")
            fields.append(data)
            fields.extend(topics)
    except (KeyError, TypeError, ValueError):
        raise ValueError("incomplete public observation") from None
    _scan_artifact_fields(fields, patterns)
    return len(receipt["logs"])


def accept_record(path, record):
    from private_relay import store
    if set(record) != {"envelope", "meter", "buyer"}:
        raise ValueError("unexpected relay data")
    env = envelope_from_dict(record["envelope"])
    if encode(envelope_to_dict(env)) != encode(record["envelope"]):
        raise ValueError("unapproved envelope fields")
    created = store(path, env, buyer=record["buyer"], meter=record["meter"])
    if type(created) is not bool:
        raise ValueError("relay store did not report whether it created a record")
    return env, created


def collect(path, count):
    if not 1 <= count <= 8:
        raise ValueError("invalid order count")
    seen = []
    created = 0
    deadline = time.monotonic() + 900
    while created < count and time.monotonic() < deadline:
        with connect() as peer:
            peer.settimeout(25)
            send(peer, {"pull": seen})
            record = receive(peer)["record"]
        if record is None:
            continue
        env, is_new = accept_record(path, record)
        claim_id = digest(b"public-claim", record).hex()
        if claim_id not in seen:
            seen.append(claim_id)
        if is_new:
            created += 1
        report(durable=is_new, channel=env.channel.hex(), job=env.receipt.job.hex())
    if created != count:
        raise TimeoutError("missing orders")


def read_key(root, name):
    directory = root.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid()
            or directory.st_mode & 0o077):
        raise ValueError("untrusted test directory")
    with os.fdopen(os.open(root/name, os.O_RDONLY | os.O_NOFOLLOW), "rb") as key:
        info = os.fstat(key.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_size != 32 or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError("untrusted test credential")
        return key.read()


def accounts(root, expected):
    buyer, reader = PrivateKey(read_key(root, "buyer")), Reader(read_key(root, "reader"))
    if address_from_privkey(buyer) != expected or expected in (SELLER, KEEPER):
        raise ValueError("wrong test account")
    return buyer, reader


def verify_paid(chain, runtime, limit, reader, root, case, observed=None, *, batch_size=1):
    try:
        result, env, public = recover(chain, runtime, limit, reader, root, keeper=KEEPER,
                                      batch_size=batch_size)
    except SettledButUnverified as exc:
        report(**exc.settlement, settled=True, verified=False)
        raise
    if observed is not None and observed != (result, env):
        raise ValueError("chain package differs from streamed delivery")
    auth = restore(root, reader)
    chat = auth["payload"]["chat"]
    if case in ("single", "paired"):
        if encode(chat) != encode(synthetic(case)):
            raise ValueError("archived chat differs from the fixed batch trial")
        if (not isinstance(result.get("content"), str) or not result["content"].strip()
                or result.get("finish_reason") not in ("stop", "length")):
            raise ValueError("paired-profile response is incomplete or empty")
    elif case != "typo":
        marker = chat["messages"][-1]["content"].split()[-1]
        if case == "tool":
            calls = result.get("tool_calls", [])
            if len(calls) != 1 or calls[0]["function"] != {"name": "lookup", "arguments": {"code": marker}}:
                raise ValueError("tool result did not match authorized call")
        elif marker not in result["content"]:
            raise ValueError("synthetic test answer did not include marker")
    try:
        from timp.wire import decrypt_delivery
        decrypt_delivery(env.encrypted, env.release_key, env.channel, env.receipt.job, Reader.generate())
    except (CryptoError, ValueError):
        pass
    else:
        raise ValueError("wrong reader accepted")
    report(**public, verified=True, wrong_reader_rejected=True, counters=env.receipt.counters.as_tuple())
    return {key: result[key] for key in ("content", "finish_reason", "usage")}


def buyer_case(args):
    case = args.case
    cancel_after_first_delta = bool(getattr(args, "cancel_after_first_delta", False))
    limit = limit_for_case(case)
    batch_size = batch_size_for_case(case)
    expected_ueid = getattr(args, "expected_ueid", None)
    expected_instance = validate_expected_instance(getattr(args, "expected_instance", None))
    require_boot = getattr(args, "require_boot_fingerprints", False)
    primary_typo = case == "one" and getattr(args, "typo", None) is not None
    if require_boot and expected_instance is None:
        raise ValueError("boot fingerprints require --expected-instance")
    wait_for_observer = bool(getattr(args, "wait_for_observer", False))
    observer_pinned_case = wait_for_observer and case in ("leave", "single", "paired")
    if observer_pinned_case and (args.action != "buy" or expected_instance is None or not require_boot):
        raise ValueError("observer-gated case requires instance and boot fingerprints")
    if primary_typo and (args.action != "buy" or not wait_for_observer
                         or not require_boot or expected_instance is None):
        raise ValueError("primary Typo requires observer, boot-fingerprint and instance controls")
    observed_typo = case == "typo" and getattr(args, "wait_for_observer", False)
    observed_leave = observer_pinned_case and case == "leave"
    if observed_typo and (args.action != "buy" or expected_instance is None):
        raise ValueError("observed Typo purchase requires a buyer-selected VM")
    primary = _primary_clearance(args, expected_instance)
    baseline_sha256 = getattr(args, "no_order_sha256", None) if primary is not None else None
    buyer, reader = accounts(args.keys, args.buyer)
    chain = Chain(buyer, SELLER)
    root = trial_archive_path(args.keys, case, getattr(args, "trial_id", None))
    if args.action == "refund":
        from private_refund import refund_trial
        report(**refund_trial(chain, args.runtime, limit, reader, root, case,
                              batch_size=batch_size))
        return
    if args.action == "recover":
        verify_paid(chain, args.runtime, limit, reader, root, case, batch_size=batch_size)
        return
    if args.action == "scan":
        auth = restore(root, reader)
        voucher = voucher_from_dict(auth["payload"]["voucher"])
        marker = auth["payload"]["chat"]["messages"][-1]["content"].split()[-1]
        if not re.fullmatch("[0-9a-f]{32}", marker):
            raise ValueError("expected synthetic marker")
        paid = int(chain.contract.functions.paidJob(voucher.channel, voucher.job).call())
        events = scan_claim(chain, args.outbox, voucher, marker) if paid else 0
        report(**flags(args.outbox.parent, [marker, marker.encode().hex()]),
               paid=paid, claim_events_checked=events)
        return
    if root.exists():
        raise ValueError("case already started")
    with connect() as peer:
        proof_options = {"controls": True, "revoked": args.revoked,
                         "batch_size": batch_size}
        if expected_ueid is not None:
            proof_options["expected_ueid"] = expected_ueid
        if expected_instance is not None:
            proof_options["expected_instance"] = expected_instance
        approved = prove(peer, args.runtime, limit, **proof_options)
        proof_report = {"proof": "accepted", "controls": approved[1]["rejected"]}
        if require_boot:
            proof_report["boot_fingerprints"] = _required_boot_fingerprints(peer, approved[1])
        replacement_sha256 = None
        if primary is not None:
            clearance, _record, _record_sha256, clearance_instance, _load, require_replacement = primary
            replacement_sha256 = _replacement_digest(
                require_replacement, clearance, peer, approved, clearance_instance,
                args.runtime, args.revoked, expected_ueid,
            )
            proof_report["replacement_sha256"] = replacement_sha256
            proof_report["baseline_sha256"] = baseline_sha256
        report(**proof_report)
        if wait_for_observer:
            private_start = _wait_for_observer()
            if primary is not None:
                after_go = _recheck_primary_clearance(
                    primary, args, peer, approved, args.revoked, expected_ueid,
                )
                if after_go != replacement_sha256:
                    raise ValueError("no-order replacement changed")
            report(observer_ready=True, private_start=private_start)
        root.mkdir(mode=0o700)
        def place(chat):
            action = {"leave": "disconnect", "cancel": "cancel"}.get(case, "complete")
            frame_observer = None
            if (((case in ("one", "two", "tool") or observed_typo) and action == "complete")
                    or (observed_leave and action == "disconnect")
                    or (case == "cancel" and cancel_after_first_delta)):
                marker = chat["messages"][-1]["content"].split()[-1]
                if not re.fullmatch(r"[0-9a-f]{32}", marker):
                    raise ValueError("invalid synthetic observation input")
                frame_observer = PrivateFrameScanner(marker)
            purchase_options = {"action": action, "revoked": args.revoked}
            if expected_ueid is not None:
                purchase_options["expected_ueid"] = expected_ueid
            if expected_instance is not None:
                purchase_options["expected_instance"] = expected_instance
            if cancel_after_first_delta:
                purchase_options["cancel_after_first_delta"] = True
            if frame_observer is not None:
                purchase_options["frame_observer"] = frame_observer
            received = purchase(peer, approved, chat, chain, buyer, reader, root,
                                **purchase_options)
            if cancel_after_first_delta:
                # The partial stream intentionally has no final envelope, so
                # report only the confirmed worker acknowledgment and count.
                report(funding=chain.open_tx, action=action, **received)
            else:
                if frame_observer is None:
                    observation = None
                elif observed_leave:
                    observation = frame_observer.request_summary()
                else:
                    observation = frame_observer.summary()
                report(funding=chain.open_tx, action=action, **(
                    {"frame_observation": observation} if observation is not None else {}
                ))
            if received is not None and not cancel_after_first_delta:
                return verify_paid(chain, args.runtime, limit, reader, root, case, received,
                                   batch_size=batch_size)
        if case == "typo":
            from private_typo import exercise
            if observed_typo:
                exercise(args.typo, place, marker=secrets.token_hex(16))
            else:
                exercise(args.typo, place)
            report(typo_output_matched=True)
        elif primary_typo:
            from private_typo import exercise
            exercise(args.typo, place, marker=secrets.token_hex(16), max_tokens=limit)
            report(typo_output_matched=True)
        else:
            place(synthetic(case))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=("health", "prove", "collect", "buy", "recover", "scan", "refund"))
    p.add_argument("--runtime")
    p.add_argument("--keys", type=Path)
    p.add_argument("--buyer")
    p.add_argument("--typo", type=Path)
    p.add_argument("--outbox", type=Path)
    p.add_argument("--count", type=int, default=1)
    p.add_argument("--wait-for-observer", action="store_true",
                   help="wait for a local GO line after proof and before starting a synthetic order")
    p.add_argument("--trial-id", help="select a separate synthetic trial archive (canonical positive decimal)")
    p.add_argument("--case", choices=("typo", "one", "two", "leave", "cancel", "tool", "single", "paired"))
    p.add_argument("--revoked", action="append", default=[], metavar="IDENTIFIER",
                   help="deny an exact local attestation identifier (repeatable)")
    p.add_argument("--expected-ueid",
                   help="pin the independently approved nonzero H100 UEID (0x followed by 40 hex digits)")
    p.add_argument("--expected-instance", metavar="NAME:ID",
                   help="pin the signed GCE instance name and canonical numeric ID")
    p.add_argument("--require-boot-fingerprints", action="store_true",
                   help="require boot digests from the exact pinned live TLS certificate")
    p.add_argument("--no-order-record", type=Path,
                   help="buyer-local verified no-order baseline record for the primary Typo purchase")
    p.add_argument("--no-order-sha256",
                   help="lowercase SHA-256 pin for the buyer-local no-order baseline record")
    p.add_argument("--cancel-after-first-delta", action="store_true",
                   help="for buy --case cancel, wait for and verify one synthetic encrypted delta before canceling")
    args = p.parse_args()
    if args.expected_ueid is not None:
        if args.action not in ("buy", "prove"):
            p.error("--expected-ueid supports only buyer buy and prove actions")
        try:
            args.expected_ueid = _validate_expected_ueid(args.expected_ueid)
        except ValueError:
            p.error("--expected-ueid must be a nonzero 0x-prefixed 20-byte hexadecimal identifier")
    if args.expected_instance is not None:
        if args.action not in ("buy", "prove"):
            p.error("--expected-instance supports only buyer buy and prove actions")
        try:
            args.expected_instance = validate_expected_instance(args.expected_instance)
        except ValueError:
            p.error("--expected-instance must be a valid GCE NAME:ID pin")
    primary_typo = (args.action == "buy" and args.case == "one" and args.typo is not None)
    has_clearance_flag = args.no_order_record is not None or args.no_order_sha256 is not None
    if primary_typo:
        if args.no_order_record is None or args.no_order_sha256 is None:
            p.error("primary Typo requires --no-order-record and --no-order-sha256")
        if (str(args.no_order_record) in ("", ".")
                or _SHA256_HEX.fullmatch(args.no_order_sha256) is None):
            p.error("primary Typo requires a nonempty record path and lowercase SHA-256")
    elif has_clearance_flag:
        p.error("no-order clearance flags are only valid for the primary Typo purchase")
    if args.require_boot_fingerprints:
        if args.action not in ("buy", "prove"):
            p.error("--require-boot-fingerprints supports only buyer buy and prove actions")
        if args.expected_instance is None:
            p.error("--require-boot-fingerprints requires --expected-instance")
    if args.case == "one" and args.typo is not None and (
            args.action != "buy" or not args.wait_for_observer
            or not args.require_boot_fingerprints or args.expected_instance is None):
        p.error("primary Typo for --case one requires --wait-for-observer, "
                "--require-boot-fingerprints, and --expected-instance")
    if (args.cancel_after_first_delta
            and (args.action != "buy" or args.case != "cancel")):
        p.error("--cancel-after-first-delta supports only buy --case cancel")
    if args.wait_for_observer:
        if args.case == "typo" and args.expected_instance is None:
            p.error("observed Typo purchases require --expected-instance")
        pinned_observer_cases = ("leave", "single", "paired")
        if (args.case in pinned_observer_cases
                and (args.expected_instance is None or not args.require_boot_fingerprints)):
            p.error("observer-gated leave, single and paired cases require --expected-instance and --require-boot-fingerprints")
        supported_observer_case = (
            args.action == "buy"
            and (args.case in ("one", "two", "tool", "typo", *pinned_observer_cases)
                 or (args.case == "cancel" and args.cancel_after_first_delta))
        )
        if not supported_observer_case:
            p.error("--wait-for-observer supports buy cases one, two, tool, pinned typo, and opt-in cancel")
    try:
        args.trial_id = validate_trial_id(args.trial_id)
    except ValueError as exc:
        p.error(str(exc))
    if args.trial_id is not None:
        if args.action not in ("buy", "scan", "recover", "refund"):
            p.error("--trial-id supports only buyer buy, scan, recover and refund actions")
        if args.case not in _TRIAL_CASES:
            p.error("--trial-id requires a supported synthetic buyer case")
    try:
        args.revoked = tuple(sorted(_revoked_values(args.revoked)))
    except ValueError as exc:
        p.error(str(exc))
    if args.action == "collect":
        collect(args.outbox, args.count)
    elif args.action == "health":
        with connect() as peer:
            send(peer, {"health": True})
            if receive(peer) != {"ready": True}:
                raise ValueError("not ready")
            report(ready=True)
    elif args.action == "prove":
        if args.case not in (None, "one", "single", "paired"):
            p.error("prove supports the one 128-token and single or paired 32-token profiles")
        batch_size = batch_size_for_case(args.case or "single")
        with connect() as peer:
            try:
                execution, auth = prove(peer, args.runtime, limit_for_case(args.case or "single"),
                                        controls=True, revoked=args.revoked, batch_size=batch_size,
                                        **({"expected_ueid": args.expected_ueid}
                                           if args.expected_ueid is not None else {}),
                                        **({"expected_instance": args.expected_instance}
                                           if args.expected_instance is not None else {}))
            except StartupError as exc:
                report(stage=str(exc))
                raise
            except RuntimeError as exc:
                # Only fixed, pre-order failure names are public diagnostics.
                if str(exc) in ("worker rejected launch", "worker rejected isolate", "worker rejected attest"):
                    report(stage=str(exc))
                raise
            boot_fingerprints = None
            boot_failed = False
            if args.require_boot_fingerprints:
                try:
                    boot_fingerprints = _required_boot_fingerprints(peer, auth)
                except ValueError:
                    boot_failed = True
            started = time.monotonic()
            send(peer, {"probe": "finish"})
            response = receive(peer, 128)
            if response != {"probe": "closed"}:
                for reason in ("reap", "timeout", "rescan", "changed", "cleanup"):
                    if response == {"probe": reason}:
                        report(stage=reason)
                raise ValueError("probe cleanup unconfirmed")
            if boot_failed:
                raise ValueError("boot fingerprints rejected")
            proof_report = {"proof": "accepted", "controls": auth["rejected"],
                            "ref": execution.attestation_ref.hex(),
                            "probe_close_roundtrip_ms": round((time.monotonic() - started) * 1000)}
            if boot_fingerprints is not None:
                proof_report["boot_fingerprints"] = boot_fingerprints
            report(**proof_report)
    else:
        if (not args.keys or not args.case or not args.buyer or not args.runtime
                or (args.action == "buy" and args.case == "typo" and not args.typo)):
            p.error("missing test identity, runtime, case or Typo binary")
        buyer_case(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        report(failed=type(exc).__name__)
        sys.exit(1)
