"""Buyer-selected GCE instance pin validation."""
from copy import deepcopy

import pytest

from private_instance_pin import require_signed_instance, validate_expected_instance


PIN = "gpu-job-19:18446744073709551615"
CLAIMS = {"submods": {"gce": {
    "instance_name": "gpu-job-19",
    "instance_id": "18446744073709551615",
}}}


def test_expected_instance_pin_accepts_canonical_gce_name_and_uint64_id():
    assert validate_expected_instance(PIN) == PIN
    assert require_signed_instance(CLAIMS, PIN) is True


@pytest.mark.parametrize("value", [
    "GPU-job-19:1", "gpu_job:1", "-gpu:1", "gpu-:1", "a" * 64 + ":1",
    "gpu:0", "gpu:01", "gpu:+1", "gpu:18446744073709551616", "gpu:１２",
    "gpu:1:2", 7,
])
def test_expected_instance_pin_rejects_malformed_names_and_ids_without_echo(value):
    with pytest.raises(ValueError) as exc:
        validate_expected_instance(value)
    assert str(value) not in str(exc.value)


@pytest.mark.parametrize("mutation", [
    lambda gce: gce.__setitem__("instance_name", "other-vm"),
    lambda gce: gce.__setitem__("instance_id", "7"),
    lambda gce: gce.pop("instance_name"),
    lambda gce: gce.pop("instance_id"),
    lambda gce: gce.__setitem__("instance_id", 18446744073709551615),
    lambda gce: gce.__setitem__("instance_id", "01"),
])
def test_signed_instance_claims_must_match_both_canonical_fields_without_echo(mutation):
    claims = deepcopy(CLAIMS)
    mutation(claims["submods"]["gce"])
    with pytest.raises(ValueError) as exc:
        require_signed_instance(claims, PIN)
    assert "gpu-job-19" not in str(exc.value)
    assert "18446744073709551615" not in str(exc.value)
