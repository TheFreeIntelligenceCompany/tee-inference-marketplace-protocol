# Phase A · Verifiable inference

A signed hardware report can establish a device state. Connecting that state to a particular request requires an approved loader, its model bytes, the participating workers, a protected data path and a signing key controlled by the measured workload.

On December 9, 2026, an independent local verifier accepted an archived Intel TDX quote at its historical verification time. NVIDIA’s local verifier confirmed a public Hopper report signature and matching measurements, then rejected the overall result due to an expired driver RIM signing chain. Those archives come from different machines and dates. All inference and benchmark results recorded here used a CPU fixture. Fresh single-GPU inference, eight-rank inference and hardware throughput remain open gates. [Intel replay](results/archive.json) · [NVIDIA replay](results/nvidia-archives.json) · [Host inventory](results/preflight.json)

| Spike | Executable experiment and decision |
| --- | --- |
| [A1 · CPU and GPU evidence](A1-attestation.md) | Verify raw vendor evidence on a buyer-controlled host. Bind both devices to one known-answer run. |
| [A2 · Loaded model identity](A2-identity.md) | Hash the buffers the reference loader consumes, including tokenizer, precision and runtime. |
| [A3 · Large-model execution](A3-multi-gpu.md) | Pin the physical rank and fabric inventory and the 32B model at a specific revision. |
| [A4 · Metering](A4-metering.md) | Sign request-local engine counts. Explicitly trust the measured runtime for hidden activity. |
| [A5 · Overhead and cost](A5-performance.md) | Run the same streaming workload against dedicated ordinary and confidential servers. |
| [A6 · Lifecycle](A6-lifecycle.md) | Require fresh challenges, current collateral and verifier-held generations. |

An additional [public production evidence trial](../hardware/README.md#live-public-evidence-obtained-without-renting-gpus) verified fresh CPU and GPU reports independently. The paid endpoint required credentials, which leaves actual inference and workload/fabric binding open.

## Run the local research suite

From the repository root, use Python 3.12 and the dependencies in [requirements.txt](requirements.txt). The first installation needs network access. All default tests and benchmarks then run locally.

```sh
uv venv --python 3.12 .cache/phase-a-venv
uv pip install --python .cache/phase-a-venv/bin/python -r A/requirements.txt
. .cache/phase-a-venv/bin/activate
python -B -m unittest discover -s A -v
python -B A/hardware.py preflight
python -B A/hardware.py archive
python -B A/benchmark.py
```

The suite ran 24 tests. Each component benchmark excludes three warmups. Percentiles use the nearest observed rank. The raw benchmark names identify scope, sample count and units. A5 uses a separate paired harness and reports each stream run. [Test output](results/tests.txt) · [Benchmark results](results/local.json)

The fixture signatures and model IDs are private to Phase A. A deployed settlement adapter needs an authenticated application key, a buyer-approved execution policy and request/model commitments in its own signing domain. A public dispute must commit to encrypted or blinded outputs. The toy hashes in A are local test values.

## Hardware prerequisites

Both live paths target single-node, Intel TDX guests. The trusted computing base includes the kernel, measured launcher, immutable userspace, model loader, CUDA and collective libraries, workers, OS policy and hardware roots. The buyer must reproduce and pin the expected boot measurements and restrict guest administration, configfs quote access, runtime modification and raw signing access. An image that lets an untrusted provider call the quote API on arbitrary report data defeats the application binding. dstack's compose measurement and replayed event log can help establish the image baseline. Flashbots’ TDX-controlled signing keys illustrate how to reuse a verified key for application outputs. [dstack verification](https://github.com/Phala-Network/dstack-cloud/blob/master/docs/verification.md) · [Flashbots Flashtestations](https://github.com/flashbots/flashtestations)

A measured guest must collect the attached devices’ evidence itself, establish secure sessions to those devices and exclude remote fallback workers. A common nonce alone cannot establish physical co-location. Hardware protects neither availability nor every timing, cache or physical side channel. Use public synthetic prompts for the acceptance runs until the confidential client-to-workload channel is separately bound and verified. [NVIDIA threat model](https://docs.nvidia.com/nvidia-secure-ai-with-blackwell-and-hopper-gpus-whitepaper.pdf) · [NVIDIA attestation architecture](https://docs.nvidia.com/confidential-computing/containers/attestation)
