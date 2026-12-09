# A1 · Independently verifying a GPU inference run

**Hypothesis.** A fresh Intel TDX quote can bind an in-guest receipt key, the model identity and the exact NVIDIA evidence for the device on which a measured launcher runs a known-answer test.

**Literature and decision.** Use the C++ SDK’s file-input local verifier on buyer-controlled Linux. It can validate raw evidence independently of a provider verdict and compares measurements with vendor reference integrity manifests (RIMs). Intel DCAP supplies the CPU trust chain. The buyer also pins secure boot, disabled debug, GPU UEID, firmware, TDX measurements and the known-answer workload. A missing verifier, unrecognized claim, nonzero SDK result or unavailable collateral stops acceptance. Separate raw-evidence verification allows the infrastructure provider and verifier to be operated independently. [NVIDIA CLI](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/1.0.0/sdk-cli/command-reference.html) · [NVIDIA claim semantics](https://docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/gpu_claims.html) · [Intel quote verifier](https://github.com/Phala-Network/dcap-qvl)

**Recorded evidence.** Replaying an upstream TDX quote against signed collateral at June 20, 2025 00:00 UTC produced status UpToDate with no advisories. The local median was 709 µs over 30 replays including file reads. A changed quote and expired collateral both failed. The snapshot and upstream MIT license are in the tree. The source files at this commit are the provenance of the sample. [Upstream Intel quote and collateral](https://github.com/Phala-Network/dcap-qvl/tree/cb077e1a53ba96cf5bfc7ee9d46c7ed6313fc550/sample) · [Local result](results/archive.json)

The NVIDIA 2.1.0 Linux/aarch64 verifier checked a published Hopper report from SDK package 2.7.3 on December 9, 2026. The device signature, secure boot, nonce and RIM measurement comparison succeeded. The driver RIM chain had expired on June 1, 2026. The final SDK result was 12. Substituting a fresh, unrelated nonce returned 504. A second NVIDIA test archive named driver 590.12, for which the RIM service returned HTTP 404 and SDK code 104. These observations establish how the verifier handles archived evidence and collateral loss. No GPU was attached to the verification container. [Recorded claims and codes](results/nvidia-archives.json) · [NVIDIA SDK archive](https://github.com/NVIDIA/attestation-sdk/blob/e1f9881ccb82d129070b3ea30d9f3092408ace37/common-test-data/serialized_test_evidence/hopper_evidence.json) · [Legacy sample package](https://pypi.org/project/nv-local-gpu-verifier/2.7.3/)

## Reproduce the NVIDIA archive replay

Install NVIDIA’s `nvattest` 2.1.0 and matching libnvat on Ubuntu with RIM and OCSP access. The recorded ARM packages were version 2.1.0.1795211591-1. The archive preparer downloads public synthetic/test inputs, verifies the Python wheel digest and packages the vendor’s original SPDM bytes in the CLI’s file-input format. The following invocations intentionally produce rejection exit codes with the recorded collateral. Future vendor collateral may change the outcome.

```sh
python A/replay_gpu.py /tmp/phase-a-public-replay
for f in /tmp/phase-a-public-replay/driver*.json; do
  nonce=$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))[0]["nonce"])' "$f")
  nvattest attest --device gpu --verifier local --gpu-evidence-source file \
    --gpu-evidence-file "$f" --nonce "$nonce" --format json
done
nvattest attest --device gpu --verifier local --gpu-evidence-source file \
  --gpu-evidence-file /tmp/phase-a-public-replay/driver550.json \
  --nonce 0000000000000000000000000000000000000000000000000000000000000000 --format json
```

## Fresh single-GPU acceptance

Use an already configured TDX guest with one ready Hopper in production CC mode, Linux configfs TSM, the CUDA build of PyTorch, `nvidia-smi`, `nvattest` and the Phase A dependencies. The measured launcher checks CC and DevTools mode, loads the measured toy weights into a CUDA tensor, computes four argmax steps, signs the output, and requests a TDX quote. The trusted guest must own the configfs interface. The buyer machine needs current Intel PCS and NVIDIA RIM/OCSP as well as the SDK. [Linux TSM report API](https://github.com/torvalds/linux/blob/v6.12/Documentation/ABI/testing/configfs-tsm) · [NVIDIA guest modes](https://docs.nvidia.com/confidential-computing/virtual-machines/deployment-guide/guest)

```sh
# Buyer. Send only the printed random nonce to the measured launcher.
python A/hardware.py challenge /tmp/a1-buyer.sqlite

# Measured guest. Return bundle.json to the buyer.
python A/hardware.py collect "$BUYER_NONCE" > bundle.json

# Buyer. Policy comes from the independently reviewed hardware/image baseline.
python A/hardware.py verify bundle.json policy.json /tmp/a1-buyer.sqlite
```

The policy is a JSON object. Set `model` and `launcher` from the buyer’s trusted checkout via `hardware.py preflight`. Set `tdx` to an object containing lower-case hexadecimal values for `mr_td`, `rt_mr0` through `rt_mr3`, `mr_config_id`, `td_attributes` and `xfam`. Select `gpu_ueid`, `gpu_hwmodel`, `gpu_driver` and `gpu_vbios` strings from approved device and release records. The buyer's SQLite database enforces a five-minute challenge window and one successful use. This fixture returns public known-answer data. Extending it to private inference requires an authenticated channel terminating inside the measured workload.

**Adversarial coverage and remaining gate.** Tests cover independent roots, foreign/reused challenges, mismatched device bindings, disabled policy claims and Intel signature corruption. Passing the above live round trip on an audited production image is still required. Merely assembling an expected `policy.json` from a provider’s own bundle would discard the measurement check. [Checker](hardware.py) · [Tests](test_lab.py)
