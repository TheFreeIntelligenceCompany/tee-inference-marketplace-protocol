"""Synthetic regressions for paid private delivery verification controls."""

from copy import deepcopy

import pytest

from private_delivery_controls import run_paid_private_delivery_controls
from test_private_receipt import _result, _setup
from timp.wire import envelope_to_dict


def _paid_synthetic_case():
    execution, payload, reader, meter_key, signer_key = _setup()
    envelope = execution.execute(payload, meter_key, signer_key, _result)
    settled_amount = execution.check(payload, envelope)
    return execution, payload, reader, envelope, settled_amount


def test_changed_completion_and_wrong_execution_binding_are_rejected_on_copies():
    execution, payload, reader, envelope, settled_amount = _paid_synthetic_case()
    payload_before = deepcopy(payload)
    envelope_before = envelope_to_dict(envelope)

    report = run_paid_private_delivery_controls(
        execution, payload, envelope, reader, settled_amount=settled_amount
    )

    assert report == {
        "outer_claim_amount": settled_amount,
        "execution_rejections": ["S08", "S09"],
        "original_claim_unchanged": True,
    }
    assert payload == payload_before
    assert envelope_to_dict(envelope) == envelope_before
    assert execution.check(payload, envelope) == settled_amount
    assert execution.recover(payload, envelope, reader)["content"] == _result(None)["content"]


def test_control_helper_requires_the_already_verified_paid_amount():
    execution, payload, reader, envelope, settled_amount = _paid_synthetic_case()
    with pytest.raises(ValueError, match="settled amount"):
        run_paid_private_delivery_controls(
            execution, payload, envelope, reader, settled_amount=settled_amount + 1
        )
