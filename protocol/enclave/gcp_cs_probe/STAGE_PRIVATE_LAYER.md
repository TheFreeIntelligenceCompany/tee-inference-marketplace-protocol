# Recreate the private worker dependency layer offline

## Buyer verification of the restricted Qwen release

Use a checkout of the buyer you have reviewed. The [local release policy](private_release.py) pins the exact [release record](private-plan-44.json). That record identifies worker source `ab3f7122f3351c588fbd7e8b73ffa8f2b5b6e7a0`. The buyer and observer may have later revisions. The digest of the reconstructed layer covers the allowlisted files from that worker. An unrelated change to an observer outside the image leaves the layer unchanged.

[The offline verifier](private_reference.py) checks the complete model identity, primary settings and privacy policy, stages the dependency files, builds the worker layer and reconstructs the image manifest. Start from the repository root, with the protocol Python environment installed and trusted Git, zstd and Go 1.26.4 available on the local path. Use a copy of the public inputs obtained independently of the seller.

* Obtain the [publisher's Qwen2.5-7B-Instruct Git objects](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/tree/a09a35458c702b33eeacc393d103063234e8bc28) at commit `a09a35458c702b33eeacc393d103063234e8bc28`. The offline check reads the committed file tree and Git LFS pointers. It does not download the weights. In the measured worker, [model staging](qwen_stage.py) verifies the actual bytes before sealing the directory and dropping privileges.
* Obtain all 21 files from `verified_artifacts` in [the dependency lock](build_private_layer.lock.json). Use an otherwise empty directory. Staging checks the digest of each artifact before unpacking it.
* Obtain the raw vLLM base manifest and configuration with the two `crane` commands below. Preserve the original bytes. No private registry credentials or deployed image descriptor are needed.

Run this command using local paths to those inputs.

```sh
PYTHONPATH=protocol python3 -B protocol/enclave/gcp_cs_probe/private_reference.py --hf-repository /path/to/qwen-git --artifacts /path/to/locked-artifacts --base-manifest /path/to/qwen.base.json --base-config /path/to/qwen.base.config
```

A complete match prints a JSON record of public identifiers. The optional `--runtime-only` flag emits just the matching image digest. Treat a nonzero exit, missing field or mismatch as a refusal. Never substitute a digest from a seller when reconstruction fails. This preflight needs no account, payment or live GPU.

The release record is a buyer-controlled reference, with no automated signing or distribution service. The test client enforces the record before a new order. Live approval additionally requires fresh signed platform evidence, a matching TLS certificate, job keys and model-load generation. A reproducible build alone cannot establish the behavior of the reviewed software, the safety of the base OS or the confidentiality of a specific conversation.

### Release 44 on December 14, 2026

The [Linux build](private-rebuild-44-linux.json) and [macOS buyer preflight](private-reference-44-result.json) matched the frozen worker layer and image. They used different operating systems on the same Studio with the same administrator, Git source and cached input files. The [single-hostname change](private-policy-image-44-result.json) changed the image digest and stopped the buyer before it issued a challenge. The [review worksheet](PRIVATE_REVIEW.md) describes the separate reproduction required before admission.

### Historical Linux reconstruction of the trial 41 image on December 14, 2026

The [recorded Linux build](private-rebuild-41-linux.json) used fresh downloads of all 21 dependency artifacts and both base descriptors. The build ran offline as an unprivileged user in an ARM64 Linux container with a read-only root and no host mounts. It staged 950 files and reconstructed the AMD64 worker image manifest. Its digest matched the [image appraised on the H100 in trial 41](private-trial-41.json). The Go tool reported a shared default workspace and installation path. The build used its local standard library with modules and network disabled.

This exercises a second operating system on the same Studio and under the same administrator. Independent reproduction by a separate operator and review of the base image and dependencies remain open.

## Recreate just the dependency layer

`stage_private_layer.py` builds the dependency tree from the 19 pinned Python wheels, NVIDIA NVAT archive, and Ubuntu libseccomp package in the verified lock. It requires the directory to contain exactly those 21 regular files. It checks every SHA-256 before parsing any archive, uses no network access and runs no package installer or artifact code, then checks each reconstructed file against the lock before writing a new destination.

The tool reproduces 950 locked files and their staged modes. The cryptography wheel already contains the exact `RECORD` used in the layer. For the other wheels it regenerates the metadata created by the original `uv` installation. The cffi package's generated console script is not included, but its verified row remains in the generated `RECORD`. The Ubuntu `.deb` stores its data archive as zstd. Staging uses the host's existing `zstd` command to decompress bytes in memory. No packages are installed.

Run from a clean project tree that contains `protocol/` and the locked builder files. The destination must not exist.

```sh
python3 protocol/enclave/gcp_cs_probe/stage_private_layer.py --artifacts /path/to/locked-artifacts --destination /path/to/project/layer
```

To reproduce the release layer after staging, run the builder.

```sh
python3 protocol/enclave/gcp_cs_probe/build_private_layer.py /path/to/private-layer.tar --root /path/to/project --lock /path/to/project/protocol/enclave/gcp_cs_probe/build_private_layer.lock.json
```

The archive builder validates the staged file hashes and modes and hashes the allowlisted source files from the checked-out project at build time. A successful staging run alone does not prove the source tree or final release tar matches a particular revision. Compare the final tar's SHA-256 with the expected value.

## Reconstruct an image digest manually

The December 13 private trial used worker source `5ca9cba682ca855dcd5ad7024b54bf8d8ff22c7b`. Use that revision in a separate clean staging tree for the two steps above. Use absolute output paths outside the tree. For the historical comparison below, run the following commands from a separate checkout of verifier revision `fc7d6dd`. That historical [digest verifier](image_digest/main.go) reconstructed the original log policy. The current verifier additionally requires the image label `tee.launch_policy.monitoring_memory_allow=never` along with `tee.launch_policy.log_redirect=never`. For new images use the current verifier, both labels in the build and the new expected digest. The historical digest must fail under this new policy. The verifier is separate from the code included in the image.

Obtain the two raw public vLLM base descriptors by digest, or use verified copies from a mirror. These commands use crane v0.20.6. Preserve the bytes without formatting the JSON or adding a newline.

```sh
crane manifest vllm/vllm-openai@sha256:6cf9808ca8810fc6c3fd0451c2e7784fb224590d81f7db338e7eaf3c02a33d33 > qwen.base.json
```

```sh
crane config vllm/vllm-openai@sha256:6cf9808ca8810fc6c3fd0451c2e7784fb224590d81f7db338e7eaf3c02a33d33 > qwen.base.config
```

Preinstall Go 1.26.4 before going offline. Other toolchains may produce different gzip bytes. With the same uncompressed tar, Go 1.27.4 produced a different compressed layer and failed the image check. This command needs no registry access once the toolchain and inputs are present.

```sh
GOTOOLCHAIN=go1.26.4 go run protocol/enclave/gcp_cs_probe/image_digest/main.go qwen.base.json qwen.base.config /path/to/private-layer.tar sha256:e621c2469167c844b5ec4d99815e1172c7e26240d45bc68ec3e9edeee8a079cc
```

The tool authenticates the base manifest first, then checks the base config size and hash against it. It reconstructs the exact worker entrypoint, working directory, user, port, log policy, layer history and descriptors used by the deployment. It writes the final digest to standard output only on a match. Compare this independently approved digest with the authenticated workload claim before any private request. Never use a seller's advertised hash as the only approval.

### Observed comparison

An offline Studio rebuild used 21 locked artifacts, 950 dependency files, 20 source files and the pinned base descriptors. The tool did not receive the deployed image config or manifest. The measured manifest matched. An altered layer failed the comparison.

| Object | Bytes | SHA-256 |
| --- | ---: | --- |
| TIMP tar | 138,567,680 | `811b766b212bc77e5892411efca7038f0b88ed1206df3df90cc11e30a7366fbb` |
| Compressed layer | 51,179,957 | `3af06f2682b34cd5536385e44e71b5cfc58dfde7db064e3d2c11edf76284919c` |
| Reconstructed config | 24,466 | `cb5f14b9e3a17e55d7f014e117256f910a8b2cc29f323e29574eda17ad814a64` |
| Reconstructed manifest | 4,509 | `e621c2469167c844b5ec4d99815e1172c7e26240d45bc68ec3e9edeee8a079cc` |

The comparison links a particular source revision and dependency set to the attested container identity. It relies on the pinned upstream base image and downloaded binaries. It does not rebuild those components from source, audit their behavior or establish which model bytes were loaded at runtime. The measured loader and the buyer's model manifest checks are separate requirements.
