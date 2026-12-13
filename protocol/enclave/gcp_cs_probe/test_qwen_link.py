"""Challenge binding and buyer policy regression tests. No hardware required."""
from copy import deepcopy
import pytest
from qwen_link import gpu_nonce, bound_challenge, check_policy, identity


def test_signed_gpu_ids_must_be_the_same_160_bit_integer():
    from qwen_buyer import check_gpu_join
    uid = (1 << 158) + 42
    local = dict(ueid=str(uid), driver_version="driver", vbios_version="firmware")
    google = dict(local, ueid=f"0x{uid:040X}")
    check_gpu_join(local, google)
    for bad in [str(uid+1), "0"+str(uid), "+"+str(uid), str(uid)+" ", "", "0", str(1 << 160), None]:
        with pytest.raises(ValueError):
            check_gpu_join(dict(local, ueid=bad), google)
    for bad in [f"0x{uid+1:040x}", f"{uid:040x}", str(uid), "0x" + "0"*40, "0xab", None]:
        with pytest.raises(ValueError):
            check_gpu_join(local, dict(google, ueid=bad))
    for field in ("driver_version", "vbios_version"):
        with pytest.raises(ValueError):
            check_gpu_join(local, dict(google, **{field: "different"}))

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
