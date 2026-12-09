"""Paired benchmark for two existing vLLM servers using synthetic token-ID prompts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import random
import re
import statistics
import time
from urllib.request import Request, urlopen

from lab import encode, require


def workload(count, seed):
    rng = random.Random(seed)
    rows = []
    for i in range(count):
        input_len, output_len = ((128, 64), (512, 128), (2048, 256))[i % 3]
        shared = [200] * (input_len // 2) if i % 2 == 0 else []
        ids = shared + [rng.randrange(256, 2048) for _ in range(input_len - len(shared))]
        rows.append((ids, output_len))
    return rows


def counters(base):
    text = urlopen(base + "/metrics", timeout=15).read().decode()
    totals = []
    for suffix in ("sum", "count"):
        name = "vllm:iteration_tokens_total_" + suffix
        values = re.findall("^" + name + r'(?:\{[^\n]*\})?\s+([0-9.eE+\-]+)(?:\s+\d+)?$', text, re.M)
        require(values, "missing vLLM metric " + name)
        totals.append(sum(map(float, values)))
    return totals


def request(base, model, row):
    ids, output_len = row
    payload = {"model": model, "prompt": ids, "max_tokens": output_len, "ignore_eos": True,
               "temperature": 0, "stream": True, "stream_options": {"include_usage": True}}
    req = Request(base + "/v1/completions", data=encode(payload),
                  headers={"Content-Type": "application/json"})
    start = time.perf_counter()
    first = last = usage = None
    done = False
    with urlopen(req, timeout=180) as response:
        for line in response:
            if not line.startswith(b"data:"):
                continue
            data = line[5:].strip()
            if data == b"[DONE]":
                done = True
                break
            event = json.loads(data)
            if event.get("choices") and event["choices"][0].get("text"):
                last = time.perf_counter()
                if first is None:
                    first = last
            if event.get("usage"):
                usage = event["usage"]
    require(done and first is not None and usage and usage["completion_tokens"] == output_len
            and usage["prompt_tokens"] == len(ids), "incomplete stream or inconsistent token count")
    return {"input": len(ids), "output": output_len, "ttft_s": first - start,
            "visible_tpot_s": (last - first) / max(1, output_len - 1),
            "e2e_s": time.perf_counter() - start}


def percentile(values, fraction):
    return sorted(values)[math.ceil(len(values) * fraction) - 1]


def measure(base, model, rows, concurrency, rate):
    require(concurrency > 0 and rows and math.isfinite(rate) and rate >= 0, "benchmark parameters")
    before = counters(base)
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        samples = list(pool.map(lambda row: request(base, model, row), rows))
    elapsed = time.perf_counter() - start
    after = counters(base)
    token_sum, steps = [end - begin for begin, end in zip(before, after)]
    require(steps > 0 and token_sum > 0, "engine counters reset or idle")
    generated = sum(sample["output"] for sample in samples)
    summary = {"elapsed_s": elapsed, "output_tokens_per_s": generated / elapsed,
               "tokens_per_engine_step": token_sum / steps,
               "usd_per_million_output_tokens": rate * elapsed / 3600 * 1_000_000 / generated,
               "requests": len(samples), "generated": generated}
    for key in ("ttft_s", "visible_tpot_s", "e2e_s"):
        for fraction in (0.50, 0.95, 0.99):
            summary[f"p{int(fraction * 100)}_{key}"] = percentile([r[key] for r in samples], fraction)
    return {"summary": summary, "samples": samples}


def paired(ordinary, confidential, model, *, count, concurrency, repetitions, rates, seed):
    require(repetitions >= 1 and count >= 1, "positive sample size")
    endpoints = {"ordinary": ordinary, "confidential": confidential}
    result = {"provenance": "caller-supplied endpoints and hourly rates; mode requires external evidence",
              "model": model, "seed": seed, "requests_per_run": count, "concurrency": concurrency,
              "usd_per_node_hour": rates, "pairs": []}
    for i in range(repetitions):
        rows = workload(count, seed + i)
        pair = {"workload_sha256": hashlib.sha256(encode(rows)).hexdigest()}
        order = list(endpoints) if i % 2 == 0 else list(reversed(endpoints))
        for mode in order:
            base = endpoints[mode].rstrip("/")
            for row in workload(3, seed + repetitions + i):
                request(base, model, row)
            pair[mode] = measure(base, model, rows, concurrency, rates[mode])
        result["pairs"].append(pair)
    for metric in ("output_tokens_per_s", "p95_ttft_s", "p95_e2e_s", "tokens_per_engine_step"):
        ratios = [p["confidential"]["summary"][metric] / p["ordinary"]["summary"][metric]
                  for p in result["pairs"]]
        result.setdefault("median_confidential_over_ordinary", {})[metric] = statistics.median(ratios)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("ordinary", "confidential", "model"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--ordinary-hourly", required=True, type=float)
    parser.add_argument("--confidential-hourly", required=True, type=float)
    parser.add_argument("--count", type=int, default=90)
    parser.add_argument("--concurrency", type=int, default=16)
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--seed", type=int, default=704)
    args = parser.parse_args()
    print(json.dumps(paired(args.ordinary, args.confidential, args.model, count=args.count,
                            concurrency=args.concurrency, repetitions=args.repetitions,
                            rates={"ordinary": args.ordinary_hourly, "confidential": args.confidential_hourly},
                            seed=args.seed), indent=2))


if __name__ == "__main__":
    main()
