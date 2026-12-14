"""Synthetic regression tests for buyer-only sealed-frame marker observation."""

import base64

import pytest
from nacl.public import PrivateKey as ReaderKey

import private_client
from private_frame_scan import PrivateFrameScanner
from private_transport import (
    PRIVATE_DELTA_PLAINTEXT_BYTES,
    PRIVATE_ORDER_PLAINTEXT_BYTES,
    SEALED_BOX_OVERHEAD_BYTES,
    encrypt_delta,
    seal_private_order,
    split_delta_text,
)
from test_private_client import Peer, _purchase_fixture
from test_private_receipt import _result, _setup
from timp.wire import envelope_to_dict


MARKER = "0123456789abcdef0123456789abcdef"


def _ciphertext_frame(kind, marker_bytes=b"", offset=None):
    field = {"sealed": "sealed", "delta": "delta"}[kind]
    plaintext_size = PRIVATE_ORDER_PLAINTEXT_BYTES if kind == "sealed" else PRIVATE_DELTA_PLAINTEXT_BYTES
    raw = bytearray(b"\x9d" * (plaintext_size + SEALED_BOX_OVERHEAD_BYTES))
    if marker_bytes:
        if offset is None:
            offset = len(raw) - len(marker_bytes)
        raw[offset:offset + len(marker_bytes)] = marker_bytes
    return {field: base64.b64encode(raw).decode("ascii")}


@pytest.mark.parametrize("pattern", [
    MARKER.encode(),
    MARKER.upper().encode(),
    bytes.fromhex(MARKER),
    MARKER.encode().hex().encode(),
    MARKER.encode().hex().upper().encode(),
])
def test_scanner_rejects_each_marker_representation_in_decoded_ciphertext(pattern):
    scanner = PrivateFrameScanner(MARKER)
    with pytest.raises(ValueError, match="private marker observed") as failure:
        scanner.observe(_ciphertext_frame("sealed", pattern))
    assert MARKER not in str(failure.value)


def test_scanner_detects_a_marker_split_across_adjacent_same_kind_frames():
    scanner = PrivateFrameScanner(MARKER)
    pattern = MARKER.encode()
    split = len(pattern) // 2
    scanner.observe(_ciphertext_frame("sealed"))
    scanner.observe(_ciphertext_frame("delta", pattern[:split]))
    with pytest.raises(ValueError, match="private marker observed"):
        scanner.observe(_ciphertext_frame("delta", pattern[split:], offset=0))


def test_real_complete_stream_scans_sealed_request_fragments_and_final_before_recovery():
    execution, payload, reader, meter_key, signer_key = _setup()
    text = "fragmented-synthetic-completion-" * 300
    generated = {
        "content": text,
        "finish_reason": "stop",
        "usage": {"uncached": 140, "cached": 0, "visible": 32, "reasoning": 0},
    }
    envelope = execution.execute(payload, meter_key, signer_key, lambda _chat: generated)
    job = bytes.fromhex(payload["voucher"]["job"][2:])
    reader_key = ReaderKey.generate()
    sealed = seal_private_order(payload, bytes(reader_key.public_key))
    fragments = split_delta_text(text, job, 0)
    frames = [
        encrypt_delta(job, index, fragment, bytes(reader.public_key), signer_key)
        for index, fragment in enumerate(fragments)
    ]
    scanner = PrivateFrameScanner(MARKER)
    scanner.observe(sealed)
    result, recovered = private_client.finish(
        Peer(*frames, {"envelope": envelope_to_dict(envelope)}),
        execution,
        payload,
        reader,
        frame_observer=scanner,
    )
    assert result["content"] == text
    assert recovered == envelope
    assert scanner.summary() == {
        "sealed_frames": 1,
        "delta_frames": len(fragments),
        "final_claims": 1,
        "frames_checked": len(fragments) + 2,
        "marker_matches": 0,
    }


def test_request_only_summary_counts_one_sealed_frame_without_claiming_a_result():
    scanner = PrivateFrameScanner(MARKER)
    scanner.observe(_ciphertext_frame("sealed"))
    assert scanner.request_summary() == {
        "sealed_frames": 1,
        "frames_checked": 1,
        "marker_matches": 0,
    }
    with pytest.raises(ValueError, match="observation is incomplete"):
        scanner.summary()


def test_request_only_summary_rejects_any_frame_after_the_request():
    scanner = PrivateFrameScanner(MARKER)
    scanner.observe(_ciphertext_frame("sealed"))
    scanner.observe(_ciphertext_frame("delta"))
    with pytest.raises(ValueError, match="request observation incomplete"):
        scanner.request_summary()


def test_changed_delta_marker_is_rejected_before_delta_decryption(monkeypatch):
    execution, payload, reader, _meter, _signer = _setup()
    scanner = PrivateFrameScanner(MARKER)
    scanner.observe(_ciphertext_frame("sealed"))
    monkeypatch.setattr(private_client, "decrypt_delta", lambda *_a: pytest.fail("delta decrypted before scan"))
    with pytest.raises(ValueError, match="private marker observed"):
        private_client.finish(
            Peer(_ciphertext_frame("delta", bytes.fromhex(MARKER))),
            execution,
            payload,
            reader,
            frame_observer=scanner,
        )


def test_final_claim_marker_is_rejected_before_receipt_check_or_decryption(monkeypatch):
    execution, payload, reader, meter, signer = _setup()
    envelope = execution.execute(payload, meter, signer, _result)
    frame = {"envelope": envelope_to_dict(envelope)}
    ciphertext = bytearray(bytes.fromhex(frame["envelope"]["encrypted"][2:]))
    ciphertext[:16] = bytes.fromhex(MARKER)
    frame["envelope"]["encrypted"] = "0x" + bytes(ciphertext).hex()
    scanner = PrivateFrameScanner(MARKER)
    scanner.observe(_ciphertext_frame("sealed"))
    monkeypatch.setattr(execution, "check", lambda *_a, **_k: pytest.fail("claim checked before scan"))
    with pytest.raises(ValueError, match="private marker observed"):
        private_client.finish(
            Peer({"envelope": frame["envelope"]}),
            execution,
            payload,
            reader,
            frame_observer=scanner,
        )


def test_matching_sealed_request_marker_stops_purchase_before_funding(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    sealed = _ciphertext_frame("sealed", MARKER.encode())
    monkeypatch.setattr(private_client, "seal_private_order", lambda *_a: sealed)
    scanner = PrivateFrameScanner(MARKER)
    with pytest.raises(ValueError, match="private marker observed") as failure:
        private_client.purchase(
            peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
            action="complete", frame_observer=scanner,
        )
    assert MARKER not in str(failure.value)
    assert chain.opens == 0
    assert not (tmp_path / "approval.sealed").exists()


def test_disconnect_scans_only_sealed_request_before_funding(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(private_client, "seal_private_order", lambda *_a: _ciphertext_frame("sealed"))
    scanner = PrivateFrameScanner(MARKER)
    events = []
    open_channel = chain.open

    def open_after_request_scan(*args, **kwargs):
        assert scanner.request_summary() == {
            "sealed_frames": 1, "frames_checked": 1, "marker_matches": 0,
        }
        events.append("funding")
        return open_channel(*args, **kwargs)

    chain.open = open_after_request_scan

    result = private_client.purchase(
        peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
        action="disconnect", frame_observer=scanner,
    )

    assert result is None
    assert events == ["funding"]
    assert chain.opens == 1
    assert scanner.request_summary() == {
        "sealed_frames": 1, "frames_checked": 1, "marker_matches": 0,
    }


def test_scanner_rejects_bad_frame_shapes_without_disclosing_marker():
    scanner = PrivateFrameScanner(MARKER)
    with pytest.raises(ValueError, match="invalid observation frame") as failure:
        scanner.observe({"delta": "x", "text": MARKER})
    assert MARKER not in str(failure.value)


def test_scanner_enforces_frame_size_and_protocol_fragment_limits():
    scanner = PrivateFrameScanner(MARKER)
    scanner.observe(_ciphertext_frame("sealed"))
    with pytest.raises(ValueError, match="frame exceeds size limit"):
        scanner.observe({"delta": "x" * 140_000})

    bounded = PrivateFrameScanner(MARKER)
    bounded.observe(_ciphertext_frame("sealed"))
    empty_delta = _ciphertext_frame("delta")
    for _ in range(512):
        bounded.observe(empty_delta)
    with pytest.raises(ValueError, match="invalid observation sequence"):
        bounded.observe(empty_delta)


def test_trial_enables_scan_only_for_the_three_complete_marker_cases(tmp_path, monkeypatch, capsys):
    from contextlib import contextmanager
    from types import SimpleNamespace
    import private_trial

    observed = []
    scanner = SimpleNamespace(summary=lambda: {
        "sealed_frames": 1,
        "delta_frames": 0,
        "final_claims": 1,
        "frames_checked": 2,
        "marker_matches": 0,
    })

    def make_scanner(marker):
        assert len(marker) == 32 and marker == marker.lower()
        observed.append(marker)
        return scanner

    peer = object()
    @contextmanager
    def connect():
        yield peer

    monkeypatch.setattr(private_trial, "PrivateFrameScanner", make_scanner)
    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), object()))
    chain = SimpleNamespace(open_tx="synthetic-transaction")
    monkeypatch.setattr(private_trial, "Chain", lambda *_: chain)
    monkeypatch.setattr(private_trial, "prove", lambda *_a, **_k: (object(), {"rejected": []}))
    purchases = []

    def purchase(*_args, **kwargs):
        purchases.append(kwargs)
        return None

    monkeypatch.setattr(private_trial, "purchase", purchase)
    for case in ("one", "two", "tool"):
        args = SimpleNamespace(
            action="buy",
            case=case,
            keys=tmp_path,
            buyer="synthetic-buyer",
            runtime="sha256:" + "01" * 32,
            revoked=(),
            outbox=None,
            typo=None,
        )
        private_trial.buyer_case(args)

    output = capsys.readouterr().out
    assert len(observed) == 3 and len(set(observed)) == 3
    assert all("frame_observer" in options for options in purchases)
    assert output.count('"frame_observation"') == 3
    assert "marker_matches" in output and "private marker" not in output
    assert all(marker not in output for marker in observed)
