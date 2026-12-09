# A3 · Whole-environment tensor-parallel execution

**Hypothesis.** A buyer can accept a multi-rank inference run when a measured single-node launcher binds every worker to a GPU, independently verified device evidence covers all ranks and fabric interfaces, and the approved model is the one loaded.

**Literature and decision.** The NVIDIA Hopper HGX PPCIe recipe covers eight GPUs and four NVSwitches. Its verifier includes topology checks after device evidence appraisal. The GPU and switch reports expose physical device interface (PDI) claims. Only this full 8×4 profile is implemented here. Missing PDI evidence, fewer workers, remote workers, another CPU platform and Blackwell deployments require another verified profile. The [DeepSeek hardware research](../hardware/README.md) covers larger, model-specific candidate machines. [NVIDIA PPCIe architecture](https://docs.nvidia.com/attestation/attestation-client-tools-ppcie-sdk-cpp/latest/ppcie_architecture.html) · [HGX prerequisites](https://docs.nvidia.com/attestation/attestation-client-tools-ppcie-sdk-cpp/latest/ppcie_quickstart_guide.html) · [Switch claims](https://docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/nvswitch_claims.html)

**Fixture evidence.** A CPU vocabulary projection partitions columns across one to four logical ranks, computes per-rank maxima, and reduces the winners. The selected token agrees for every row and tested partition. Tests reject gateway-only, reordered and duplicate synthetic inventories, swapped device evidence, missing bidirectional fabric claims, seven-rank proposals and missing switches. A fixture with two signed rank reports, one switch report and one CPU report took 807 µs median to verify over 100 trials. The eight-rank physical validator also runs against inert 8×4 test vectors. No real collective bandwidth, rank execution or GPU model loading was measured. [Model and fixture verifier](lab.py) · [Fabric validation and launcher](multi_gpu.py) · [8×4 tests](test_fabric.py) · [Measurements](results/local.json)

## Large-model hardware trial

The trial uses Qwen2.5-32B-Instruct revision `5ede1c97bbab6ce5cda5812749b4c0bdf79b18dd`, vLLM 0.31.0, TP8, BF16, safetensors, an in-VM multiprocessing executor and greedy 16-token generation. The 24-entry manifest contains publisher-reported SHA-256s of 17 shards and hashes computed over seven support files. The full shards were not downloaded here. The launch script reads and hashes every local byte before loading. The read-only image must enforce file integrity throughout vLLM’s later reads, for example through a buyer-pinned verity root. An operator-controlled mutable mount would invalidate that inference. [Pinned publisher revision](https://huggingface.co/Qwen/Qwen2.5-32B-Instruct/tree/5ede1c97bbab6ce5cda5812749b4c0bdf79b18dd) · [Manifest](fixtures/qwen/manifest.json) · [vLLM collective RPC](https://docs.vllm.ai/en/v0.31.0/api/vllm/v1/executor/)

1. Prepare one exclusive HGX Hopper TDX node, eight ready confidential GPUs and four protected switches under the same measured guest. Complete NVIDIA’s PPCIe prechecks in the guest. Pin the OS, CUDA, fabric manager, vLLM wheel and transitive dependencies in the measured image. Provide NVIDIA’s local verifier and current vendor collateral on the buyer’s verifier.
2. Stage exactly the files named under `files` in the manifest into the immutable model directory, as regular files. For example, in an authorized staging environment the snippet below fetches that pinned revision, copies the selected artifacts out of the HF cache, and verifies the full weights. Budget about 65 GB for each full copy.
3. The guest starts the launcher and waits after rank registration. Generate the buyer challenge at that point, to keep initialization outside its five-minute validity window. Transfer the resulting bundle back to the buyer.
4. The buyer verifies current TDX collateral, deployment policy and report data, runs NVIDIA’s local verifier on all raw GPU and switch evidence, checks all rank UUIDs, 8 GPU and 4 switch UEIDs, and checks both directions of the PDI graph. Finally it verifies the run’s signed receipt. Unsupported claim schemas fail closed.

```sh
# Staging only; requires the huggingface_hub Python package.
python - /path/to/new/qwen32 <<'PY'
import json, shutil, sys
from pathlib import Path
from huggingface_hub import hf_hub_download
manifest = json.loads(Path("A/fixtures/qwen/manifest.json").read_text())
dest = Path(sys.argv[1])
dest.mkdir(parents=True, exist_ok=False)
for name in manifest["files"]:
    source = hf_hub_download(manifest["model"], name, revision=manifest["revision"])
    shutil.copyfile(source, dest / name)
PY
PYTHONPATH=A python -c 'import sys; from pathlib import Path; from multi_gpu import check_files; check_files(Path(sys.argv[1]))' /path/to/new/qwen32

# Measured guest. supply the independently generated nonce when prompted.
HF_HUB_OFFLINE=1 python A/multi_gpu.py collect /models/qwen32 /tmp/tp8-bundle.json

# Buyer, after the guest has finished loading, then again after receiving the bundle.
python A/hardware.py challenge /tmp/a3-buyer.sqlite
python A/multi_gpu.py verify /tmp/tp8-bundle.json hgx-policy.json /tmp/a3-buyer.sqlite
```

`hgx-policy.json` contains the same `tdx` register object used for A1, eight `ranks` entries and four `switches` entries. Each rank has integer `rank` from 0 to 7 and string fields `uuid` (lower-case CUDA UUID without the GPU- prefix), `gpu_ueid`, `pdi`, `gpu_hwmodel`, `gpu_driver` and `gpu_vbios`. Each switch has string fields `ueid`, `pdi` and `bios`. Obtain this mapping from the independently approved physical inventory, bound to the measured guest assignment. All ranks must run inside that guest and calls to collect per-rank identity must remain private to the measured process. The trusted launcher, secure transport and reference inventory establish the rank-to-UEID association. Vendor reports alone do not enumerate CUDA’s logical rank numbers.

The hardware run is pending. It succeeds only when the live workload generates 16 token IDs and every evidence and policy check passes. Numerical correctness on arbitrary prompts still depends on the reviewed vLLM runtime.
