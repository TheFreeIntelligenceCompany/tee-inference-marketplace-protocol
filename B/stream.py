"""Off-chain authorization benchmark. One rate-controlled logical stream, no wall-clock pacing."""
import argparse
from dataclasses import asdict, dataclass
import json
import math
import platform
from pathlib import Path
from statistics import median
import time

from coincurve import PublicKey as VerifyingKey
from eth_utils import keccak

from exchange import PrivateKey, SigningKey, checkpoint, domain, sign, typed, unseal, voucher_digest

CHUNK = 8
SECONDS = 4
INTERVAL = keccak(text="Interval(bytes32 slot,bytes32 job,uint128 start,uint128 end)")


@dataclass
class StreamRun:
    scheme: str
    tokens_per_sec: int
    generated_tokens: int
    signatures: int
    retained_signatures: int
    peak_authorized_ahead_tokens: int
    cpu_ms: float


def verify(key, digest, sig):
    if len(sig) != 65 or sig[-1] not in (27,28):
        raise ValueError("invalid voucher")
    recovered = VerifyingKey.from_signature_and_message(sig[:64]+bytes([sig[-1]-27]), digest, hasher=None)
    if recovered != key:
        raise ValueError("wrong payer")


class Authorizations:
    """Compare independent intervals (baseline), exact cumulative updates, and rolling preauthorization."""
    def __init__(self, scheme, rate, budget, buyer, slot, job, separator):
        if scheme not in {"per-chunk", "cumulative", "rolling"}:
            raise ValueError("unknown scheme")
        self.scheme, self.rate, self.budget = scheme, rate, budget
        self.buyer, self.slot, self.job, self.separator = buyer, slot, job, separator
        self.held = []
        self.ceiling = self.signed = self.peak_ahead = 0

    def digest(self, start, end):
        if self.scheme == "per-chunk":
            return typed(self.separator, ["bytes32"] * 3 + ["uint128", "uint128"],
                         [INTERVAL, self.slot, self.job, start, end])
        return voucher_digest(self.separator, self.slot, self.job, end)

    def accept(self, start, end, sig):
        if end > self.budget or end <= self.ceiling:
            raise ValueError("stale or over budget")
        if self.scheme == "per-chunk" and start != self.ceiling:
            raise ValueError("interval gap or overlap")
        verify(self.buyer.public_key, self.digest(start, end), sig)
        if self.scheme == "per-chunk":
            self.held.append(sig)
        else:
            self.held[:] = [sig]
        self.ceiling = end

    def before_chunk(self, consumed, next_total):
        # 1 unit per token. Window spans approx 250ms at the selected offered rate.
        window = max(CHUNK, math.ceil(self.rate / 4))
        refill = self.scheme == "rolling" and self.ceiling - consumed <= window // 2
        if next_total <= self.ceiling and not (refill and self.ceiling < self.budget):
            return
        end = min(self.budget, consumed + window) if self.scheme == "rolling" else next_total
        sig = sign(self.buyer, self.digest(consumed, end))
        self.accept(consumed, end, sig)
        self.signed += 1
        self.peak_ahead = max(self.peak_ahead, end - consumed)


def run(scheme, rate):
    budget = rate * SECONDS
    wallet = Authorizations(scheme, rate, budget, SigningKey(), keccak(text="slot"), keccak(text="job"),
                            domain(31337, "0x" + "01" * 20))
    start = time.process_time_ns()
    for consumed in range(0, budget, CHUNK):
        end = min(budget, consumed + CHUNK)
        wallet.before_chunk(consumed, end)
        assert consumed < end <= wallet.ceiling <= budget
    elapsed = (time.process_time_ns() - start) / 1e6
    assert wallet.ceiling == budget
    return StreamRun(scheme, rate, budget, wallet.signed, len(wallet.held), wallet.peak_ahead, elapsed)


def delivery_run(rate):
    """Encrypt, attest, verify and decrypt each full prefix without RPC or a GPU."""
    total = rate * SECONDS
    reader, meter = PrivateKey.generate(), SigningKey()
    slot, job = keccak(text="slot"), keccak(text="job")
    separator = domain(31337, "0x" + "01" * 20)
    transmitted = 0
    timings = []
    for start in range(0, total, CHUNK):
        end = min(total, start + CHUNK)
        begin = time.process_time_ns()
        plaintext = b"word" * end
        r, enc, release = checkpoint(slot, job, reader.public_key, plaintext, (0,0,end,0), end == total)
        hash_to_sign = r.digest(separator, slot)
        verify(meter.public_key, hash_to_sign, sign(meter, hash_to_sign))
        assert unseal(slot, job, reader, enc, release) == plaintext
        timings.append((time.process_time_ns() - begin) / 1e6)
        transmitted += len(enc)
    timings.sort()
    return {"tokens_per_sec": rate, "checkpoints": len(timings), "package_bytes": transmitted,
            "plaintext_bytes": 4 * total, "cpu_ms": round(sum(timings), 2),
            "p95_checkpoint_ms": round(timings[math.ceil(len(timings) * .95) - 1], 3)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    rows = []
    for rate in (50, 100, 250, 500, 1000):
        for scheme in ("per-chunk", "rolling", "cumulative"):
            samples = [run(scheme, rate) for _ in range(5)]
            row = asdict(samples[-1])
            row["cpu_ms"] = round(median(x.cpu_ms for x in samples), 2)
            rows.append(row)
    deliveries = [delivery_run(rate) for rate in (50, 100, 250, 500, 1000)]
    output = json.dumps({"machine": platform.machine(), "python": platform.python_version(),
                         "logical_seconds": SECONDS, "chunk_tokens": CHUNK, "cpu_repeats": 5,
                         "rows": rows, "delivery": deliveries}, indent=2)
    if args.out:
        args.out.write_text(output+"\n")
    print(output)


if __name__ == "__main__":
    main()
