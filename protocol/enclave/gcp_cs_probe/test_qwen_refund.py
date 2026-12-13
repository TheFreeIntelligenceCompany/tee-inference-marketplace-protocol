"""Only refund a completed, expired demo channel to its own buyer."""
import pytest
from qwen_receipt import SELLER, RATES
from qwen_refund import refund_amount, BUYERS

def test_expired_demo_channel_only():
    buyer = BUYERS[0]
    terms = (SELLER, "meter", b"r" * 32, 100, RATES, 0)
    state = (terms, buyer, 1000, 53, False)
    assert refund_amount(state, buyer, 53, 100) == 947
    for changed in [
        (state, buyer, 53, 99), (state, BUYERS[1], 53, 100), (state, buyer, 54, 100),
        ((terms, buyer, 1001, 53, False), buyer, 53, 100),
        ((terms, "other", 1000, 53, False), "other", 53, 100),
        ((("other", *terms[1:]), buyer, 1000, 53, False), buyer, 53, 100)
    ]:
        with pytest.raises(ValueError):
            refund_amount(*changed)
