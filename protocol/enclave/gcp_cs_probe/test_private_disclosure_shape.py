"""Paired application-frame comparison for 128x1 fixed-v2 delivery."""

import io

from coincurve import PrivateKey
from nacl.public import PrivateKey as BoxKey

from qwen_link import encode
from private_client import authorize, finish
from private_engine import profile
from private_frame_scan import PrivateFrameScanner
from private_receipt import Session
from private_transport import (encrypt_delta, open_private_order, receive,
                               seal_private_order, send, split_delta_text)
from test_private_receipt import SETTINGS, _setup
from timp.execution_evidence import FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES
from timp.wire import compute_charge, envelope_to_dict


def _wire(frame):
    stream = io.BytesIO()
    send(stream, frame)
    raw = stream.getvalue()
    assert int.from_bytes(raw[:4], "big") == len(raw) - 4
    assert receive(io.BytesIO(raw)) == frame
    return raw


def _application_case(execution, buyer, reader, meter_key, signer_key,
                      worker_box, prompt, result, usage, marker, *, split=False):
    chat = {"messages": [{"role": "user", "content": prompt}], "tools": []}
    payload, terms, _salt = authorize(execution, chat, buyer, reader)
    request = seal_private_order(payload, bytes(worker_box.public_key))
    assert open_private_order(request, worker_box)["chat"] == chat
    request_wire = _wire(request)

    envelope = execution.execute(payload, meter_key, signer_key, lambda _chat: {
        "content": result, "finish_reason": "stop", "usage": usage,
    })
    job = bytes.fromhex(payload["voucher"]["job"][2:])
    if split:
        point = len(result) // 2
        pieces = (result[:point], result[point:])
    else:
        pieces = tuple(split_delta_text(result, job, 0))
    deltas = [encrypt_delta(job, index, piece, terms.reader, signer_key)
              for index, piece in enumerate(pieces)]
    final = {"envelope": envelope_to_dict(envelope)}
    final_wire = _wire(final)
    delta_wires = [_wire(frame) for frame in deltas]

    scanner = PrivateFrameScanner(marker)
    scanner.observe(request)
    peer = io.BytesIO(b"".join(delta_wires) + final_wire)
    recovered, received = finish(peer, execution, payload, reader, frame_observer=scanner)
    charge = execution.check(payload, received)
    assert recovered["content"] == result
    assert received == envelope
    assert charge == compute_charge(envelope.receipt.counters, terms.rates) > 0
    assert envelope.receipt.counters.as_tuple() == tuple(usage[name] for name in (
        "uncached", "cached", "visible", "reasoning"))
    assert len(envelope.encrypted) == FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES
    assert scanner.summary() == {
        "sealed_frames": 1,
        "delta_frames": len(deltas),
        "final_claims": 1,
        "frames_checked": len(deltas) + 2,
        "marker_matches": 0,
    }

    # The seller's retained/outbox record also carries only the typed public
    # claim and participant addresses; it has no prompt or result field.
    record = {"buyer": payload["buyer"], "meter": execution.meter,
              "envelope": envelope_to_dict(envelope)}
    from private_worker import _canonical_public_record
    record = _canonical_public_record(record, expected_buyer=payload["buyer"],
                                      expected_meter=execution.meter)
    record_wire = _wire(record)
    assert set(record) == {"buyer", "meter", "envelope"}

    clear_fields = (request, *deltas, final, record)
    for value in clear_fields:
        assert marker.encode() not in encode(value)
    assert {"sealed"} == set(request)
    assert all(set(frame) == {"delta"} for frame in deltas)
    assert set(final) == {"envelope"}
    return {
        "chat": chat,
        "request": request,
        "request_wire": request_wire,
        "deltas": deltas,
        "delta_wires": delta_wires,
        "final": final,
        "final_wire": final_wire,
        "record": record,
        "record_wire": record_wire,
        "envelope": envelope,
        "usage": usage,
        "charge": charge,
        "recovered": recovered,
        "summary": scanner.summary(),
    }


def _public_widths(case):
    envelope = case["record"]["envelope"]
    receipt = envelope["receipt"]
    return (
        len(envelope["channel"]), len(str(envelope["ceiling"])),
        len(str(envelope["valid_until"])), len(envelope["voucher_sig"]),
        len(envelope["witness_sig"]), len(receipt["job"]),
        tuple(len(str(receipt["counters"][name])) for name in
              ("uncached", "cached", "visible", "reasoning")),
        len(receipt["package_hash"]), len(receipt["release_hash"]),
        len(envelope["encrypted"]), len(envelope["release_key"]),
        len(case["record"]["buyer"]), len(case["record"]["meter"]),
    )


def test_128x1_fixed_v2_hides_request_and_result_size_but_exposes_delta_count():
    fixed_settings = {**SETTINGS, "profile": profile(128, batch_size=1)}
    execution, _initial, reader, meter_key, signer_key = _setup(settings=fixed_settings)
    assert execution.settings["profile"] == profile(128, batch_size=1)
    buyer = PrivateKey()
    worker_box = BoxKey.generate()

    marker_short = "0123456789abcdef0123456789abcdef"
    marker_long = "fedcba9876543210fedcba9876543210"
    short_prompt = "short private note " + marker_short
    long_prompt = "longer confidential note " + marker_long + (" extra detail" * 12)
    chats = [
        {"messages": [{"role": "user", "content": prompt}], "tools": []}
        for prompt in (short_prompt, long_prompt)
    ]
    from timp.wire import estimate_prompt_tokens
    shared_input_count = min(
        estimate_prompt_tokens(chat["messages"], tools=chat["tools"])
        for chat in chats
    ) - 1
    usage = {"uncached": shared_input_count, "cached": 0,
             "visible": 20, "reasoning": 0}
    short_output = "answer " + marker_short
    long_output = "answer " + marker_long + (" with more private detail" * 12)

    short = _application_case(execution, buyer, reader, meter_key, signer_key,
                              worker_box, short_prompt, short_output, usage,
                              marker_short)
    long = _application_case(execution, buyer, reader, meter_key, signer_key,
                             worker_box, long_prompt, long_output, usage,
                             marker_long)

    assert short["recovered"]["content"] != long["recovered"]["content"]
    assert len(short["chat"]["messages"][0]["content"]) < len(long["chat"]["messages"][0]["content"])
    assert len(short["recovered"]["content"]) < len(long["recovered"]["content"])
    assert len(short["request_wire"]) == len(long["request_wire"])
    assert [len(frame) for frame in short["delta_wires"]] == [len(frame) for frame in long["delta_wires"]]
    assert len(short["final_wire"]) == len(long["final_wire"])
    assert len(short["record_wire"]) == len(long["record_wire"])
    assert _public_widths(short) == _public_widths(long)
    assert short["usage"] == long["usage"]
    assert short["charge"] == long["charge"]
    assert short["charge"] > 0
    assert short["summary"]["delta_frames"] == long["summary"]["delta_frames"] == 1
    assert short["request"] != long["request"]
    assert short["deltas"] != long["deltas"]
    assert short["final"] != long["final"]

    # The same complete answer can be sent in two independently authenticated
    # stream frames. The application exposes that count while keeping each
    # delta and the fixed-v2 final package at the same size.
    split = _application_case(execution, buyer, reader, meter_key, signer_key,
                              worker_box, short_prompt, short_output, usage,
                              marker_short, split=True)
    assert split["recovered"]["content"] == short["recovered"]["content"]
    assert split["summary"]["delta_frames"] == 2
    assert len(split["request_wire"]) == len(short["request_wire"])
    assert [len(frame) for frame in split["delta_wires"]] == [
        len(short["delta_wires"][0]), len(short["delta_wires"][0]),
    ]
    assert len(split["final_wire"]) == len(short["final_wire"])
