# Recreate the private worker dependency layer offline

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

## Reconstruct the measured H100 image digest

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
