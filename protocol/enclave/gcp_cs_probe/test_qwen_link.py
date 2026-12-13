"""Challenge binding and buyer policy regression tests. No hardware required."""
from copy import deepcopy
import pytest
from qwen_link import gpu_nonce, bound_challenge, check_policy, identity

def test_every_component_of_the_execution_is_bound():
    settings = {"max_tokens": 32}
    key = "01" * 32
    h = identity(bytes(32), "sha256:" + "f"*64, "sha256:" + "a"*64,
                 settings, key, "meter", "signer")
    check_policy(h, bytes(32), "sha256:" + "f"*64, "sha256:" + "a"*64, settings)
    nv = {"report": "example"}
    for field in h:
        other = deepcopy(h)
        other[field] = "02" * 32
        assert gpu_nonce(h) != gpu_nonce(other)
        assert bound_challenge(h, nv) != bound_challenge(other, nv)
        if field in ("challenge", "runtime", "model", "settings"):
            with pytest.raises(ValueError):
                check_policy(other, bytes(32), "sha256:" + "f"*64, "sha256:" + "a"*64, settings)
    assert bound_challenge(h, nv) != bound_challenge(h, {"report": "modified"})
    with pytest.raises(ValueError):
        check_policy(h, bytes(32), "sha256:" + "f"*64, "sha256:" + "a"*64, {"max_tokens": 32.0})
