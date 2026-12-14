"""Certificate extension carrying only synthetic startup fingerprints."""
import hashlib
import os
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from private_transport import (
    _boot_fingerprint_extension,
    read_boot_fingerprints,
    server_context,
)


def _fingerprints():
    return {
        "P05": hashlib.sha256(b"synthetic P05").hexdigest(),
        "P06": hashlib.sha256(b"synthetic P06").hexdigest(),
        "P07": hashlib.sha256(b"synthetic P07").hexdigest(),
    }


def _certificate(payload=None, *, critical=False):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic.invalid")])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1))
               .not_valid_after(now + timedelta(hours=1)))
    if payload is not None:
        extension = x509.UnrecognizedExtension(
            ObjectIdentifier("2.25.275340345035633482625176392504610736686"), payload
        )
        builder = builder.add_extension(extension, critical=critical)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def test_server_certificate_roundtrips_ordered_unique_fingerprints():
    expected = _fingerprints()
    extension = _boot_fingerprint_extension(expected)
    der = _certificate(extension.value)
    assert read_boot_fingerprints(der) == expected
    from cryptography import x509
    from cryptography.x509.oid import ObjectIdentifier
    cert = x509.load_der_x509_certificate(der)
    parsed = cert.extensions.get_extension_for_oid(
        ObjectIdentifier("2.25.275340345035633482625176392504610736686")
    )
    assert parsed.critical is False
    assert isinstance(parsed.value, x509.UnrecognizedExtension)
    assert parsed.value.value == b"\x04\x60" + b"".join(
        bytes.fromhex(expected[marker]) for marker in ("P05", "P06", "P07")
    )


def test_legacy_server_certificate_has_no_boot_extension():
    der = _certificate()
    with pytest.raises(ValueError, match="boot fingerprint certificate"):
        read_boot_fingerprints(der)


@pytest.mark.parametrize("invalid", [
    {},
    {"P05": "1" * 64, "P06": "2" * 64},
    {"P05": "1" * 64, "P06": "2" * 64, "P07": "3" * 64, "extra": "4" * 64},
    {"P05": "0" * 64, "P06": "2" * 64, "P07": "3" * 64},
    {"P05": "A" * 64, "P06": "2" * 64, "P07": "3" * 64},
    {"P05": "1" * 64, "P06": "1" * 64, "P07": "3" * 64},
    {"P05": "1" * 64, "P06": 7, "P07": "3" * 64},
    [("P05", "1" * 64), ("P06", "2" * 64), ("P07", "3" * 64)],
])
def test_server_rejects_invalid_fingerprint_sets_without_echo(invalid):
    with pytest.raises(ValueError, match="boot fingerprints") as exc:
        server_context(boot_fingerprints=invalid)
    assert "P05" not in str(exc.value)
    assert "1" * 64 not in str(exc.value)


def test_reader_rejects_malformed_or_critical_extensions():
    valid = _fingerprints()
    payload = b"\x04\x60" + b"".join(bytes.fromhex(valid[name]) for name in ("P05", "P06", "P07"))
    malformed = (
        _certificate(b"\x04\x5f" + payload[2:]),
        _certificate(payload[:-1]),
        _certificate(b"\x05\x00" + payload[2:]),
        _certificate(payload, critical=True),
    )
    for der in malformed:
        with pytest.raises(ValueError, match="boot fingerprint certificate"):
            read_boot_fingerprints(der)


def test_reader_rejects_duplicate_extensions():
    from cryptography import x509
    from cryptography.x509.oid import ObjectIdentifier

    oid = ObjectIdentifier("2.25.275340345035633482625176392504610736686")
    extension = SimpleNamespace(
        oid=oid,
        critical=False,
        value=_boot_fingerprint_extension(_fingerprints()),
    )
    cert = SimpleNamespace(extensions=[extension, extension])
    with patch("cryptography.x509.load_der_x509_certificate", return_value=cert):
        with pytest.raises(ValueError, match="boot fingerprint certificate"):
            read_boot_fingerprints(b"synthetic duplicate certificate")


@pytest.mark.parametrize("der", [None, "not DER", b"", b"not a certificate"])
def test_reader_rejects_invalid_certificate_input_without_echo(der):
    with pytest.raises(ValueError, match="boot fingerprint certificate") as exc:
        read_boot_fingerprints(der)
    assert "not DER" not in str(exc.value)


def test_changed_tls_certificate_breaks_signed_settings_binding():
    from private_attestation import _validate_identity, bound_settings
    from private_engine import profile

    first_der = _certificate(_boot_fingerprint_extension(_fingerprints()).value)
    changed = dict(_fingerprints())
    changed["P05"] = hashlib.sha256(b"different synthetic P05").hexdigest()
    second_der = _certificate(_boot_fingerprint_extension(changed).value)
    approved = profile(32)
    identity = {
        "challenge": "63" * 32,
        "runtime": "sha256:" + "d" * 64,
        "model": "sha256:" + "e" * 64,
        "settings": bound_settings(approved, first_der, "a" * 64),
        "box": "ab" * 32,
        "meter": "0x" + "11" * 20,
        "signer": "0x" + "22" * 20,
    }

    _validate_identity(identity, bytes.fromhex(identity["challenge"]), identity["runtime"],
                       approved, first_der)
    with pytest.raises(ValueError, match="TLS certificate mismatch"):
        _validate_identity(identity, bytes.fromhex(identity["challenge"]), identity["runtime"],
                           approved, second_der)


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="ephemeral TLS key requires Linux memfd")
def test_server_context_embeds_fingerprints_in_real_tls_certificate():
    expected = _fingerprints()
    _, der = server_context(boot_fingerprints=expected)
    assert read_boot_fingerprints(der) == expected

def test_authenticated_certificate_drives_offline_crash_marker_check():
    from private_trial import _required_boot_fingerprints
    from private_log_scan import summarize
    from private_lifecycle_controls import _MARKERS, _fingerprint_boot_markers

    markers = [hashlib.sha256(bytes([i])).hexdigest()[:32] for i in range(4)]
    tags = _fingerprint_boot_markers(
        [_MARKERS["P05"], markers[0]],
        [_MARKERS["P06"], _MARKERS["P07"], markers[1], markers[2]],
    )
    der = _certificate(_boot_fingerprint_extension(tags).value)
    peer = SimpleNamespace(getpeercert=lambda *, binary_form: der if binary_form else None)
    settings = {"tls_sha256": hashlib.sha256(der).hexdigest()}
    auth = {"tls": der.hex(), "proof": {"identity": {"settings": settings}}}
    verified = _required_boot_fingerprints(peer, auth)
    tags = [*verified.values(), hashlib.sha256(markers[3].encode("ascii")).hexdigest()]
    assert summarize([{"log": "synthetic metadata"}], tags)["matches"] == 0
    for marker in markers:
        with pytest.raises(ValueError, match="marker detected"):
            summarize([{"log": marker}], tags)
