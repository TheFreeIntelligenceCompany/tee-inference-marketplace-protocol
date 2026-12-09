"""Time verifier components locally; rates describe this CPU fixture alone."""
import json
import platform
import statistics
import time

from hardware import archive
from lab import (MODEL, Engine, FixtureVerifier, Loaded, Ed25519PrivateKey,
                 identity, issue, pub, snapshot, verify_usage)
from serve_bench import paired
from test_bench import stream_fixture


def measure(fn, count=100):
    times = []
    for i in range(count + 3):  # omit three warmups
        start = time.perf_counter_ns()
        fn(i)
        if i >= 3:
            times.append((time.perf_counter_ns() - start) / 1000)
    return {"n": count, "median_us": statistics.median(times),
            "p95_us": sorted(times)[(95 * count + 99) // 100 - 1]}


def main():
    cpu, gpu, key = [Ed25519PrivateKey.generate() for _ in range(3)]
    mid = identity(snapshot(MODEL))
    model = Loaded(MODEL, mid)
    topology = ("rank-0", "rank-1", "switch-0")
    verifier = FixtureVerifier(pub(cpu), pub(gpu), topology, mid)
    bundles = [issue(cpu, gpu, key, mid, str(i), topology, 100) for i in range(104)]
    lease = verifier.verify(bundles[-1], "103", 100)
    engine = Engine(model, key, 2)
    visible, receipt = engine.run("red blue", tenant="tenant", request="req", limit=16, reasoning=3)
    summary = {
        "scope": "CPU research fixtures; A1 archive uses third-party signed TDX quote and historical time",
        "platform": platform.platform(), "python": platform.python_version(), "model": mid,
        "A1_verified_historical_tdx": measure(lambda _: archive(), 30),
        "A2_load_and_hash_artifacts": measure(lambda _: Loaded(MODEL, mid)),
        "A3_verify_cpu_two_rank_one_switch_fixture": measure(lambda i: verifier.verify(bundles[i], str(i), 100)),
        "A3_generate_16_single_rank": measure(lambda i: Engine(model, key, 1).run("red blue", tenant="tenant", request=str(i), limit=16)),
        "A3_generate_16_two_ranks": measure(lambda i: Engine(model, key, 2).run("red blue", tenant="tenant", request=str(i), limit=16)),
        "A4_verify_signed_receipt": measure(lambda _: verify_usage(lease, receipt, visible, "req", 2, 16)),
        "A4_example_usage": {k: receipt["body"][k] for k in ("input", "cached", "reasoning", "output")},
        "A6_active_lease_check": measure(lambda _: verifier.check_lease(lease, 101)),
    }
    with stream_fixture() as url:
        result = paired(url, url, "loopback", count=12, concurrency=4, repetitions=2,
                        rates={"ordinary": 0, "confidential": 0}, seed=704)
    summary["A5"] = {"scope": "two labels on the same CPU loopback SSE fixture; zero configured cost",
                     "requests_per_run": 12, "concurrency": 4, "repetitions": 2,
                     "runs": [{"workload_sha256": p["workload_sha256"],
                               "first_endpoint": p["ordinary"]["summary"],
                               "second_endpoint": p["confidential"]["summary"]} for p in result["pairs"]]}
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
