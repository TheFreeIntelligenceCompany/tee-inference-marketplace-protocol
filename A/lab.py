"""Executable CPU fixtures. No object produced by this module is hardware evidence."""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

HERE = Path(__file__).resolve().parent
MODEL = HERE / "fixtures" / "toy-model"
FILES = ("weights.json", "tokenizer.json", "quantization.json", "runtime.json")


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def tagged(tag, obj):
    return tag.encode("ascii") + b"\x00" + encode(obj)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pub(key):
    return key.public_key().public_bytes_raw().hex()


def signed(key, domain, body):
    return {"body": body, "signature": key.sign(tagged(domain, body)).hex()}


def verified(public_key, domain, envelope):
    body = envelope["body"]
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
    key.verify(bytes.fromhex(envelope["signature"]), tagged(domain, body))
    return body


def snapshot(directory):
    return {name: (directory / name).read_bytes() for name in FILES}


def identity(files):
    entries = {name: digest(files[name]) for name in FILES}
    # Bind the CPU implementation in addition to its accepted runtime settings.
    entries["lab.py"] = digest(Path(__file__).read_bytes())
    return digest(tagged("fixture/model/v1", entries))


class Loaded:
    def __init__(self, directory, expected_id):
        blobs = snapshot(directory)
        self.model_id = identity(blobs)
        require(self.model_id == expected_id, "artifact commitment mismatch")
        values = {name: json.loads(raw) for name, raw in blobs.items()}
        self.tokens = tuple(values["tokenizer.json"])
        self.weights = tuple(tuple(row) for row in values["weights.json"])
        require(len(set(self.tokens)) == len(self.tokens) == len(self.weights) > 0,
                "tokenizer/weight dimensions")
        require(all(len(row) == len(self.tokens) and
                    all(type(x) is int and -128 <= x <= 127 for x in row)
                    for row in self.weights), "int8 weight shape")
        require(values["quantization.json"] == {"dtype": "int8", "scale": 1}, "quantization")
        require(values["runtime.json"] == {"implementation": "integer-bigram",
                "tie_break": "lowest-index", "version": 1}, "runtime")

    def step(self, previous, ranks):
        """Partition the vocabulary projection; reduce the rank-local maxima."""
        require(1 <= ranks <= len(self.tokens), "rank count")
        row = self.weights[previous]
        local_maxima = [max((row[i], -i) for i in range(rank, len(row), ranks))
                        for rank in range(ranks)]
        return -max(local_maxima)[1]


@dataclass(frozen=True)
class Lease:
    session_key: str
    generation: int
    expires: int
    model_id: str
    firmware: frozenset


class FixtureVerifier:
    """Buyer-side state, persisted outside the simulated guest in a deployment."""
    def __init__(self, cpu_root, gpu_root, topology, model_id):
        self.cpu_root = cpu_root
        self.gpu_root = gpu_root
        self.topology = tuple(topology)
        self.model_id = model_id
        self.revoked_keys = set()
        self.revoked_firmware = set()
        self.minimum_generation = 1
        self.used = set()
        self.epoch_keys = {}

    def verify(self, bundle, challenge, now):
        manifest, devices, quote = bundle
        require(challenge not in self.used, "spent challenge")
        body = verified(self.cpu_root, "fixture/cpu/v1", quote)
        require(body["binding"] == digest(tagged("fixture/bundle/v1", [manifest, devices])),
                "CPU binding")
        require(manifest["challenge"] == challenge, "buyer nonce")
        require(manifest["model"] == self.model_id, "model pin")
        require(manifest["generation"] == self.minimum_generation, "unexpected generation")
        require(manifest["key"] not in self.revoked_keys, "revoked key")
        require(now >= body["issued"] and now < body["expires"] <= body["issued"] + 300,
                "evidence window")
        observed = []
        firmware = set()
        for envelope in devices:
            device = verified(self.gpu_root, "fixture/device/v1", envelope)
            require(device["context"] == digest(tagged("fixture/context/v1", manifest)),
                    "device context")
            require(device["firmware"] not in self.revoked_firmware, "revoked firmware")
            require(device["mode"] == "confidential", "wrong mode")
            observed.append(device["id"])
            firmware.add(device["firmware"])
        require(observed == list(self.topology) and len(set(observed)) == len(observed)
                and len(observed) > 0, "rank and fabric inventory")
        current = self.epoch_keys.setdefault(self.minimum_generation, manifest["key"])
        require(current == manifest["key"], "active key for this generation")
        self.used.add(challenge)
        return Lease(manifest["key"], manifest["generation"], body["expires"], self.model_id, frozenset(firmware))

    def check_lease(self, lease, now):
        require(lease.expires > now and lease.generation == self.minimum_generation and
                lease.session_key not in self.revoked_keys and lease.model_id == self.model_id and
                lease.firmware.isdisjoint(self.revoked_firmware),
                "inactive lease")


def issue(cpu, gpu, key, model_id, challenge, topology, now, generation=1):
    manifest = {"challenge": challenge, "model": model_id, "key": pub(key), "generation": generation}
    context = digest(tagged("fixture/context/v1", manifest))
    devices = [signed(gpu, "fixture/device/v1", {"context": context, "id": name,
                      "mode": "confidential", "firmware": "fixture-r1"}) for name in topology]
    quote = signed(cpu, "fixture/cpu/v1", {
        "binding": digest(tagged("fixture/bundle/v1", [manifest, devices])),
        "issued": now, "expires": now + 120})
    return manifest, devices, quote


class Engine:
    def __init__(self, model, key, ranks=1):
        self.model, self.key, self.ranks = model, key, ranks
        self.cache = {}

    def run(self, prompt, *, tenant, request, limit, reasoning=0):
        ids = tuple(self.model.tokens.index(w) for w in prompt.split())
        require(ids and type(limit) is int and type(reasoning) is int
                and 0 <= reasoning <= limit <= 1024, "inference limits")
        # Cache stores a computed prefill state. Namespace and model are implicit
        # in this engine instance plus the explicit tenant key.
        key = (tenant, ids)
        hit = key in self.cache
        if hit:
            state = self.cache[key]
        else:
            state = 0
            for token in ids:
                state = (self.model.step(state, self.ranks) + token) % len(self.model.tokens)
            self.cache[key] = state
        visible = []
        for index in range(limit):
            state = self.model.step(state, self.ranks)
            if index >= reasoning:
                visible.append(state)
        body = {"request": request, "model": self.model.model_id,
                "input": len(ids), "cached": len(ids) if hit else 0,
                "output": len(visible), "reasoning": limit - len(visible),
                "result": digest(tagged("fixture/output/v1", visible))}
        return visible, signed(self.key, "fixture/usage/v1", body)


def verify_usage(lease, envelope, visible, request, input_count, max_generated):
    body = verified(lease.session_key, "fixture/usage/v1", envelope)
    require(body["model"] == lease.model_id and body["request"] == request, "request binding")
    require(all(type(body[k]) is int and body[k] >= 0 for k in
                ("input", "cached", "output", "reasoning")), "count type")
    require(body["input"] == input_count and body["cached"] <= input_count, "prefill count")
    require(body["output"] == len(visible) and
            body["output"] + body["reasoning"] <= max_generated, "generation count")
    require(body["result"] == digest(tagged("fixture/output/v1", visible)), "result binding")
    return body
