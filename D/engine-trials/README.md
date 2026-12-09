# D5 live CPU engine trials

The D5 HTTP adapter served real text inference from the same Apache-2.0 checkpoint on vLLM and SGLang. This is transport and cache-reporting evidence from CPU execution. It does not establish measured GPU identity, attestation, metering integrity, payment, or production performance.

Both engines loaded the pinned [SmolLM2-135M-Instruct checkpoint](https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct/tree/12fd25f77366fa6b3b4b768ec3050bf629380bac) from local files with `HF_HUB_OFFLINE=1`. The safetensors file was 269,060,552 bytes. [result.json](result.json) records the weight and tokenizer hashes, engine builds, exact counters, and five local client timings per run.

## Observed cache behavior

[probe.mjs](probe.mjs) calls the existing [D5 engine adapter](../engine.mjs). It sends identical chat messages and generation settings five times, changing only the provider-facing salt in the sequence A, A, B, B, A. Both salts are independently generated 256-bit values. The probe reports per-request input, cached input, output, reasoning, finish reason, and a digest of the generated text. No salt or generated text is written to the result.

Use the probe's `--require-cache-report` flag to check pricing readiness. It enables the adapter's opt-in strict mode, which requires an explicit, in-bounds cached-token count even on a cache miss. Both live engines passed the full sequence in strict mode with the reporting settings below. The fixture settlement test verifies that an omitted count returns a failure and releases the reserved balance without paying the provider. The ordinary smoke default continues to normalize omitted counts to zero.

- **vLLM 0.35.0+cpu on macOS ARM64.** With `--enable-prefix-caching --enable-prompt-tokens-details`, the adapted cached-input counts were **0, 384, 0, 384, 384** for 476 input and 13 output tokens per call. Running without the details flag yielded five normalized zeros even with prefix caching enabled. The installed serving code omits the details by default, and the D adapter maps omitted cache details to zero. Require explicit cache reporting and validate warm and salted-cold requests before enabling discounted billing. [vLLM release](https://github.com/vllm-project/vllm/releases/tag/v0.35.0), [vLLM prefix caching design](https://docs.vllm.ai/en/latest/design/prefix_caching/).
- **SGLang 1.0.0 on Linux ARM64.** With `--enable-cache-report`, the adapted cached-input counts were **0, 475, 0, 475, 475** for the same 476 input and 13 output tokens per call. The live scheduler logs matched all five API counts. The installed chat endpoint forwards `request.cache_salt` into the generation request. The tokenizer manager passes that salt to the worker and UnifiedRadixCache includes it in the radix key used for the lookup. The image's radix child key combines a nonempty salt with its extra key in the cache namespace. [Released chat serving code](https://github.com/sgl-project/sglang/blob/v1.0.0/python/sglang/srt/entrypoints/openai/serving_chat.py#L1339-L1341), [Released unified radix cache](https://github.com/sgl-project/sglang/blob/v1.0.0/python/sglang/srt/mem_cache/unified_radix_cache.py#L1650-L1655), [Released radix key implementation](https://github.com/sgl-project/sglang/blob/v1.0.0/python/sglang/srt/mem_cache/radix_cache.py#L240-L248), [SGLang cache-report flag](https://docs.sglang.io/docs/advanced_features/server_arguments).

All completions reported zero reasoning tokens and the same text digest across the two engines. These are self-reported counts from ordinary CPU servers. The fresh-salt comparison shows namespace behavior for this request and configuration. Worker-side isolation under adversarial load, timing resistance, and truthful billing remain open. The two timing sets used different operating systems, thread limits and engine defaults. The pinned SGLang image disabled `/v1/responses` at startup because of an OpenAI SDK import error. The Chat Completions route used by the D5 adapter worked throughout.

## Reproduce

Use a scratch directory under the repository. The model download is about 272 MB including tokenizer files. Install the vLLM wheel on macOS ARM64 or use the published SGLang Linux ARM64 CPU image. No GPU image or host setting changes were used.

```sh
scratch="$PWD/.cache/d5-engine-cpu"
mkdir -p "$scratch/model"
hf_revision=12fd25f77366fa6b3b4b768ec3050bf629380bac
hf_url="https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct/resolve/$hf_revision"
for model_file in config.json generation_config.json merges.txt special_tokens_map.json tokenizer.json tokenizer_config.json vocab.json model.safetensors; do
  curl -fsSL --retry 2 "$hf_url/$model_file" -o "$scratch/model/$model_file" || exit 1
done
shasum -a 256 "$scratch/model/model.safetensors"
```

On macOS ARM64, create an isolated vLLM environment with Python 3.12. The published wheel is revision-pinned. The recorded dependency versions were PyTorch 2.14.0 and Transformers 5.25.1.

```sh
uv venv "$scratch/vllm" --python 3.12
UV_CACHE_DIR="$scratch/uv" uv pip install --python "$scratch/vllm/bin/python" --torch-backend cpu \
  'https://wheels.vllm.ai/4cc0dd4cb95e7cbe783e2532778520cfda95b914/vllm-0.35.0%2Bcpu-cp38-abi3-macosx_11_0_arm64.whl' \
  'torch==2.14.0' 'transformers==5.25.1'

HF_HUB_OFFLINE=1 HF_HOME="$scratch/hf" VLLM_NO_USAGE_STATS=1 DO_NOT_TRACK=1 \
VLLM_CACHE_ROOT="$scratch/vllm-runtime-cache" VLLM_CONFIG_ROOT="$scratch/vllm-config" \
XDG_CACHE_HOME="$scratch/runtime-cache" VLLM_CPU_KVCACHE_SPACE=1 OMP_NUM_THREADS=4 \
"$scratch/vllm/bin/vllm" serve "$scratch/model" --served-model-name smollm2-135m-instruct \
  --host 127.0.0.1 --port 18005 --dtype float32 --max-model-len 2048 --max-num-seqs 4 \
  --enable-prefix-caching --enable-prompt-tokens-details --enforce-eager

# In another terminal after GET /health returns 200
node D/engine-trials/probe.mjs vllm http://127.0.0.1:18005 smollm2-135m-instruct --require-cache-report
```

For SGLang, use a Linux ARM64 Docker engine. The official image's compressed layers total about 1.67 GB and contain CPU dependencies. Run it with a read-only model mount and a loopback-only published port. Use Ctrl-C to stop either engine when the probe completes.

```sh
sglang_image='lmsysorg/sglang@sha256:4d0478e729788fd9b8299d53e26b81dcf526e0bea08c2ee2fa2c55034da032a8'
docker pull --platform linux/arm64 "$sglang_image"
docker run --rm --cpus 3 --memory 8g --pids-limit 160 --shm-size 1g \
  --security-opt no-new-privileges --cap-drop ALL \
  -e HF_HUB_OFFLINE=1 -e OMP_NUM_THREADS=3 -e DO_NOT_TRACK=1 \
  --mount "type=bind,src=$scratch/model,dst=/model,readonly" -p 127.0.0.1:18006:30000 \
  --entrypoint /opt/.venv/bin/python "$sglang_image" -m sglang.launch_server \
  --model-path /model --served-model-name smollm2-135m-instruct --host 0.0.0.0 --port 30000 \
  --device cpu --dtype float32 --context-length 2048 --mem-fraction-static 0.4 \
  --max-total-tokens 4096 --max-running-requests 4 --enable-cache-report

# In another terminal after GET /health returns 200
node D/engine-trials/probe.mjs sglang http://127.0.0.1:18006 smollm2-135m-instruct --require-cache-report
```

The local host was an Apple M2 Ultra on macOS 27.0.1. Docker Engine 29.5.2 reported Linux ARM64, six vCPUs, 16,734,240,768 bytes of RAM, and approximately 118 GiB free in its VM at the start.
