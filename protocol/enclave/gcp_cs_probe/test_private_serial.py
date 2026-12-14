import hashlib
import base64

import pytest

from private_serial import review_serial_ports


PROJECT = "synthetic-project"
ZONE = "us-central1-a"
INSTANCE = "synthetic-vm"
MARKERS = [f"{i:02x}" + "a" * 30 for i in range(4)]
FINGERPRINTS = [hashlib.sha256(marker.encode()).hexdigest() for marker in MARKERS]


def make_responses(contents=None):
    contents = contents or {}
    responses = {}
    for port in range(1, 5):
        text = contents.get(port, "")
        responses[port] = {
            "kind": "compute#serialPortOutput",
            "contents": text,
            "start": "0",
            "next": str(len(text.encode("utf-8"))),
            "selfLink": (
                "https://www.googleapis.com/compute/v1/projects/"
                f"{PROJECT}/zones/{ZONE}/instances/{INSTANCE}/serialPort?port={port}&start=0"
            ),
        }
    return responses


def review(responses):
    return review_serial_ports(
        responses=responses,
        project=PROJECT,
        zone=ZONE,
        instance=INSTANCE,
        fingerprints=FINGERPRINTS,
    )


def test_reviews_complete_four_port_export_without_returning_raw_data():
    result = review(make_responses({1: "boot ok", 4: ""}))
    assert result == {
        "ports": {
            "1": {"bytes": 7}, "2": {"bytes": 0},
            "3": {"bytes": 0}, "4": {"bytes": 0},
        },
        "ports_with_output": 1,
        "total_bytes": 7,
        "matches": 0,
    }
    assert "boot ok" not in repr(result)
    assert INSTANCE not in repr(result)


def test_returned_resource_link_differs_from_request_path():
    responses = make_responses({1: "boot", 2: "secondary"})
    for response in responses.values():
        # Real Compute v1 response on all four ports, including the empty ones.
        response["selfLink"] = response["selfLink"].split("?", 1)[0] + "Output"
    assert review(responses)["total_bytes"] == 13
    responses[3]["selfLink"] += "/unexpected"
    with pytest.raises(ValueError):
        review(responses)


def test_counts_documented_byte_offsets_when_contents_are_ch_escape_text():
    responses = make_responses({1: r"\xFF"})
    responses[1]["next"] = "1"
    result = review(responses)
    assert result["ports"]["1"]["bytes"] == 1
    assert result["total_bytes"] == 1


def test_preserves_literal_backslash_when_utf8_size_matches_offset():
    literal = r"literal \xFF text"
    responses = make_responses({1: literal})
    result = review(responses)
    assert result["ports"]["1"]["bytes"] == len(literal.encode("utf-8"))


def test_rejects_marker_reconstructed_across_a_hex_escape():
    marker = MARKERS[2]
    escaped = marker[:15] + f"\\x{ord(marker[15]):02x}" + marker[16:]
    responses = make_responses({1: escaped})
    responses[1]["next"] = str(len(marker))
    with pytest.raises(ValueError):
        review(responses)


def test_rejects_base64_marker_split_across_multiline_text():
    encoded = base64.b64encode(MARKERS[1].encode()).decode()
    contents = "boot\n" + encoded[:12] + "\n" + encoded[12:] + "\nready"
    responses = make_responses({3: contents})
    responses[3]["next"] = str(len(contents.encode()))
    with pytest.raises(ValueError):
        review(responses)


@pytest.mark.parametrize("change", [
    lambda r: r.pop(4),
    lambda r: r.__setitem__(5, r[1]),
    lambda r: r[2].__setitem__("selfLink", r[2]["selfLink"].replace(ZONE, "other-zone")),
    lambda r: r[3].__setitem__("start", "1"),
    lambda r: r[1].__setitem__("next", "999"),
    lambda r: r[4].__setitem__("kind", "other"),
])
def test_refuses_missing_or_inconsistent_port_responses(change):
    responses = make_responses({1: "secret-marker-data"})
    change(responses)
    with pytest.raises(ValueError) as exc:
        review(responses)
    message = str(exc.value)
    assert "secret-marker-data" not in message
    assert INSTANCE not in message


def test_refuses_all_empty_output():
    with pytest.raises(ValueError):
        review(make_responses())


def test_refuses_synthetic_fingerprint_found_in_serial_output():
    marker = MARKERS[2]
    responses = make_responses({2: marker})
    with pytest.raises(ValueError) as exc:
        review(responses)
    assert marker not in str(exc.value)


def test_refuses_truncated_or_oversized_output():
    responses = make_responses({1: "lost"})
    responses[1]["start"] = "3"
    with pytest.raises(ValueError):
        review(responses)

    responses = make_responses({1: "x" * (1024 * 1024 + 1)})
    with pytest.raises(ValueError):
        review(responses)


def test_refuses_duplicate_or_invalid_fingerprints():
    with pytest.raises(ValueError):
        review_serial_ports(
            responses=make_responses({1: "ok"}), project=PROJECT, zone=ZONE,
            instance=INSTANCE, fingerprints=["a" * 64] * 4,
        )


def test_serial_marker_has_a_distinct_failure_without_disclosing_it():
    from private_log_scan import MarkerDetected
    with pytest.raises(MarkerDetected) as raised:
        review(make_responses({1: "boot", 2: MARKERS[1]}))
    assert str(raised.value) == "serial-port export is incomplete, unapproved or contains a marker"
    assert MARKERS[1] not in str(raised.value)
    with pytest.raises(ValueError) as incomplete:
        review({1: {}})
    assert not isinstance(incomplete.value, MarkerDetected)
