"""Wire commitments shared by the single-use Confidential Space demo and buyer."""
import hashlib
import json


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(domain, obj):
    return hashlib.sha256(b"TIMP-CS-QWEN-V1/" + domain + b"\0" + encode(obj)).digest()


def identity(challenge, runtime, model, settings, box, meter, signer):
    return dict(challenge=challenge.hex(), runtime=runtime, model=model,
                settings=settings, box=box, meter=meter, signer=signer)


def check_policy(h, challenge, runtime, model, settings):
    expected = identity(challenge, runtime, model, settings, h["box"], h["meter"], h["signer"])
    if encode(h) != encode(expected) or len(bytes.fromhex(h["box"])) != 32:
        raise ValueError("unapproved execution profile")


def gpu_nonce(h):
    return digest(b"gpu", h)


def bound_challenge(h, evidence):
    return digest(b"google", [h, evidence])


def session(bundle, *, session_factory=None):
    if session_factory is None:
        from qwen_receipt import Session as session_factory
    h = bundle["identity"]
    return session_factory(model_id=bytes.fromhex(h["model"].removeprefix("sha256:")),
                           runtime_id=bytes.fromhex(h["runtime"].removeprefix("sha256:")),
                           settings=h["settings"], attestation_ref=digest(b"proof", bundle),
                           meter=h["meter"], signer=h["signer"])
