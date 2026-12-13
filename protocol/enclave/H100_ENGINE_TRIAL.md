# Isolated Qwen engine trial

This is a proposed first step for a single H100 inside an approved Intel TDX guest. Use synthetic requests only. No provider service, wallet, chain, model download, NVIDIA verifier or public listener is part of this trial. A passing engine check does not qualify a seller.

The [full deployment template](docker-compose.gpu-tdx.yml) shares a network namespace with the provider and supplies a mutable Hugging Face cache. Keep that template separate. This trial uses a pre-staged model and only the engine's private loopback interface. Do not attach a second service, load an override file or publish a port.

## Prepare the inputs

1. Establish who controls the guest and the budget, shutdown time and teardown authorization. Require measured guest boot, a verified confidential device session and exclusive control of the launcher. Disable guest swap and core dumps. [Docker documents that tmpfs data can be swapped to disk](https://docs.docker.com/engine/storage/tmpfs/).
2. Verify the [candidate model manifest](../conformance/qwen-7b-candidate.json) as described in [the verification profile](../VERIFICATION_PROFILE.md). Place the materialized regular files at `/var/lib/timp/qwen-7b` in the guest. A Hugging Face cache with symlinks or Git LFS pointer files cannot replace the weight contents.
3. Build from a clean checkout with the `protocol/` directory as the context. The [recipe](Dockerfile.h100-trial) pins the Linux amd64 vLLM 0.8.5 base by digest. It copies the launcher, the standard-library manifest code and the reference manifest. The [build context filter](Dockerfile.h100-trial.dockerignore) excludes unrelated files. Storage for the base image, staged weights, model copy and engine scratch space must be available before the trial.

```sh
docker buildx build --platform linux/amd64 --network none \
  --file enclave/Dockerfile.h100-trial --load --tag timp-engine-trial:local .
```

This builds a local image. A registry manifest digest for the final image must be obtained and approved separately. An image ID, a tag or the digest of the vLLM base alone cannot replace this value. Provision the approved digest locally before startup. No image is pushed by these commands.

## Check the launcher without a GPU

The [launcher](verified_loader.py) checks the input mount, the pinned model identity and the basic container restrictions. It copies only approved files into a root-owned directory on private shared memory, verifies the new snapshot, removes write permissions and drops privileges before starting vLLM. It never passes the original source path to vLLM. The staging directory must remain isolated from any other process with write access for the entire engine lifetime.

Run the synthetic loader checks from `protocol/` in a disposable Linux Docker environment with swap disabled. Use a locally provisioned Python 3.12 image. The test mounts three source files and the synthetic fixture directory read-only. The test intercepts the final engine invocation to inspect credentials and load a native Python library in each compiler cache. No model or CUDA runtime is needed.

```sh
docker run --rm --pull never --network none --ipc private --read-only \
  --cap-drop ALL --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges --ulimit core=0:0 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777 \
  --tmpfs /run/timp-compiler:rw,nosuid,nodev,exec,size=64m,mode=0700,uid=10001,gid=10001 \
  -v "$PWD/../D/fixtures:/model-snapshot:ro" \
  -e TIMP_TEST_LOADER_CONTAINER=1 \
  -v "$PWD/enclave/verified_loader.py:/work/enclave/verified_loader.py:ro" \
  -v "$PWD/timp/model_manifest.py:/work/timp/model_manifest.py:ro" \
  -v "$PWD/tests/test_verified_loader.py:/work/tests/test_verified_loader.py:ro" \
  python:3.12-slim python3 -B /work/tests/test_verified_loader.py -v
```

The only executable scratch mount is a separate, ephemeral directory owned by the engine UID. The launcher directs [Triton](https://github.com/triton-lang/triton/blob/v3.2.0/python/triton/runtime/cache.py) and [TorchInductor](https://docs.pytorch.org/tutorials/recipes/torch_compile_caching_configuration_tutorial.html) to this directory. Keep ordinary temporary storage non-executable. The in-container test checks mount permissions. Native GPU compilation and the actual libraries loaded still require observation during the H100 trial.

## Compare the exact trial file

Both participants should generate the proposed file from the same reviewed source and independently approved final image reference. Set `ENGINE_IMAGE` to the fully qualified final engine reference with the `@sha256:` digest suffix. From the protocol directory run the following commands.

```sh
python3 enclave/h100_trial.py "$ENGINE_IMAGE" > engine-trial.json
python3 enclave/h100_trial.py "$ENGINE_IMAGE" --check engine-trial.json
docker compose --env-file /dev/null -f engine-trial.json config --format json
```

The checker prints the SHA-256 of the exact input bytes and rejects any change, including extra environment variables, commands, volumes or a changed image. Record that digest alongside the actual guest evidence. This digest describes the input file only. Verify independently how the guest measures the configuration, resolves the image and enforces the resulting runtime settings. Do not interpret the printed digest as RTMR3.

## What the operator must observe

- Confirm one protected H100 and the worker's association with that device. Device ordinal zero only selects an index. Verify the actual firmware, device identity and confidential mode separately.
- Inspect the effective file mounts, process identity and capabilities, isolated IPC, zero core limit, private shared memory and [network isolation](https://docs.docker.com/engine/network/drivers/none/). Ensure there are no injected hooks, additional writers, guest shells or external logging paths. Confirm that private staging uses memory in the protected guest.
- Check that a modified shard, tokenizer, template or generation configuration prevents service startup. Confirm a changed source after staging cannot change the engine input. Verify actual in-engine settings and cache state. [vLLM 0.8.5 can apply model-supplied generation defaults](https://docs.vllm.ai/en/v0.8.5/getting_started/quickstart.html).
- Exercise a synthetic request from a separately reviewed in-guest test process. Record cold startup, loading and response times, restart behavior and sanitized failure observations. The profile deliberately disables the Docker log driver. Keep any trial diagnostics free of request data.
- Resolve any mismatch before accepting private input. Stop at the preapproved time and have the responsible operator confirm teardown and billing status. No launch, shutdown or resource deletion is performed by the profile generator.
