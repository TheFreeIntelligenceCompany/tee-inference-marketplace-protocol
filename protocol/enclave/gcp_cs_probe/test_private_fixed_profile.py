"""Profile migration tests for fixed-size private delivery."""

import pytest

from private_engine import profile


@pytest.mark.parametrize("cap,batch", [(32, 1), (128, 1), (32, 2)])
def test_live_profile_pins_fixed_v2_delivery(cap, batch):
    assert profile(cap, batch_size=batch)["delivery"] == {
        "format": "fixed-v2",
        "encrypted_bytes": 16_384,
    }


def test_profile_delivery_constants_match_encrypted_package_codec():
    from private_engine import FIXED_DELIVERY_ENCRYPTED_BYTES, FIXED_DELIVERY_FORMAT
    from timp.execution_evidence import (
        FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES,
        FIXED_EXECUTION_PACKAGE_V2_MAGIC,
    )

    assert FIXED_DELIVERY_FORMAT == "fixed-v2"
    assert FIXED_EXECUTION_PACKAGE_V2_MAGIC == b"TIMP\x02"
    assert FIXED_DELIVERY_ENCRYPTED_BYTES == FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES == 16_384


def test_historical_profile_selects_only_exact_local_v1_or_v2_pair():
    from copy import deepcopy
    from private_engine import historical_profile

    current = profile(32, batch_size=2)
    legacy = deepcopy(current)
    legacy.pop("delivery")

    assert historical_profile(current, current, 32, batch_size=2) == current
    assert historical_profile(legacy, legacy, 32, batch_size=2) == legacy
    with pytest.raises(ValueError, match="differs between"):
        historical_profile(current, legacy, 32, batch_size=2)
    changed = deepcopy(legacy)
    changed["runtime"]["enable_prefix_caching"] = True
    with pytest.raises(ValueError, match="unapproved execution profile"):
        historical_profile(changed, changed, 32, batch_size=2)
    changed = deepcopy(current)
    changed["runtime"]["max_num_seqs"] = True
    with pytest.raises(ValueError, match="unapproved execution profile"):
        historical_profile(changed, changed, 32, batch_size=2)
    changed = deepcopy(current)
    changed["delivery"]["encrypted_bytes"] = 16_384.0
    with pytest.raises(ValueError, match="unapproved execution profile"):
        historical_profile(changed, changed, 32, batch_size=2)


def test_legacy_profile_is_not_accepted_by_live_settings_path():
    from copy import deepcopy
    from private_attestation import bound_settings

    legacy = deepcopy(profile(32))
    legacy.pop("delivery")
    with pytest.raises(ValueError, match="profile differs"):
        bound_settings(legacy, b"synthetic TLS", "01" * 32)
    assert bound_settings(legacy, b"synthetic TLS", "01" * 32,
                          historical=True)["profile"] == legacy


def test_current_profile_emits_and_transports_fixed_delivery_within_frame_bounds():
    import io

    from private_receipt import Session
    from private_transport import MAX_FRAME, encode, receive
    from test_private_receipt import SETTINGS, _result, _setup
    from timp.wire import envelope_to_dict

    settings = {**SETTINGS, "profile": profile(32)}
    execution, payload, reader, meter_key, signer_key = _setup(settings=settings)
    envelope = execution.execute(payload, meter_key, signer_key, _result)

    assert isinstance(execution, Session)
    assert len(envelope.encrypted) == 16_384
    assert execution.recover(payload, envelope, reader)["content"] == _result(None)["content"]
    frame = {"envelope": envelope_to_dict(envelope),
             "buyer": payload["buyer"], "meter": execution.meter}
    encoded = encode(frame)
    assert len(encoded) < MAX_FRAME
    stream = io.BytesIO(len(encoded).to_bytes(4, "big") + encoded)
    assert receive(stream) == frame
