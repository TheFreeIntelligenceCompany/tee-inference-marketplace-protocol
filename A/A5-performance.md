# A5 · Normal versus confidential serving

**Hypothesis.** Throughput, tail latency and whole-node cost per delivered token can be measured under matched concurrent workloads if model, firmware, runtime, topology, cache conditions and client stream semantics are controlled.

**Method and decision.** Use dedicated vLLM endpoints on the same GPU SKU and count. Pin the model revision, quantization, runtime image, tokenizer, driver, scheduler configuration, tensor parallelism, KV dtype/size and clock policy. Independently verify the confidential deployment and retain raw evidence. Record total node hourly prices for both controls, region, CPU/RAM, power cap, link type, cache settings and end-to-end transport. Pin or disable unrelated traffic. vLLM’s engine iteration token histogram gives scheduled tokens per step, a batching indicator that includes prefill. It cannot directly measure GPU occupancy. [vLLM production metrics](https://docs.vllm.ai/en/latest/usage/metrics/) · [vLLM serving benchmark](https://docs.vllm.ai/en/latest/cli/bench/serve/)

The client generates synthetic token IDs with a fixed seed. Each trial interleaves 128/64, 512/128 and 2,048/256 input/output lengths, and half the prompts share a prefix. Requests use streaming `/v1/completions`, fixed output length, greedy decoding and `include_usage`. Both endpoints receive identical prompts at the same concurrency. Each gets three warmups before measurement. Pair order reverses between trials. For a cold-cache experiment disable prefix caching or restart both dedicated replicas with identical cache state. For warm-cache trials prewarm both the same way and retain the hit counters.

```sh
python A/serve_bench.py --ordinary "$ORDINARY_URL" --confidential "$CONFIDENTIAL_URL" \
  --model "$SERVED_MODEL_ALIAS" --ordinary-hourly "$ORDINARY_NODE_USD_PER_HOUR" \
  --confidential-hourly "$CONFIDENTIAL_NODE_USD_PER_HOUR" \
  --count 90 --concurrency 16 --repetitions 5 > paired-c16.json
```

Repeat at concurrency 1, 4, 16 and 64 on each model/rate pair. Use an alias common to both servers and vLLM versions exposing `vllm:iteration_tokens_total_sum` and `_count`. The benchmark aborts on a broken stream, inconsistent token count, request error or unavailable metrics. A failed run must be recorded as a failure and excluded from throughput comparison. It should never count as a cheaper configuration. A full commercial run should also report failure rate under overload, maximum sustainable arrivals at an agreed latency SLO, cache hit distribution, allocator and HBM pressure, startup and idle costs. This closed-loop microbenchmark reports latency after a request obtains a concurrency slot.

**Outputs.** Results contain individual input/output counts, time to first visible text, time per visible output token, end-to-end latency, p50/p95/p99, generated tokens per second, tokens per engine step and per-pair workload digests. Time per visible token averages across the observed stream, so output buffering affects it. The cost denominator is total delivered output tokens. Whole-node dollars per million output tokens equals hourly node cost times elapsed seconds times one million divided by 3,600 and delivered output tokens. A blinded price comparison must account separately for billable input, caching, utilization and idle capacity.

**Evidence.** The loopback stream fixture executed two paired trials of 12 requests per endpoint at concurrency 4, delivering 1,792 synthetic output events per endpoint per trial. Both runs reported 6.953 scheduled tokens per simulated engine step. A negative test rejects an unterminated stream. The fixture emits synthetic bytes without GPU work, and its configured rate is zero. No CC throughput penalty, commercial throughput or break-even value has been observed. [Harness](serve_bench.py) · [Transport tests](test_bench.py) · [Raw loopback results](results/local.json)
