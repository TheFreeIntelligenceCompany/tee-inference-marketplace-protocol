# One confidential Qwen order on Base Sepolia

This is a single-use experiment with a public arithmetic prompt and test tokens. It has no route from the production registry. Never submit private input to this experiment.

## Live order on 13 December 2026 UTC

One Qwen2.5-7B-Instruct request ran on a Google Confidential Space TDX VM with one H100. The worker verified the 11 files, dropped privileges, loaded the four weight shards and passed warmup. The buyer verified the approved container and the fresh NVIDIA report before opening the channel. Changed challenge, digest and key controls were rejected. NVAT returned a decimal device identifier and Google returned a 20-byte hexadecimal identifier. Both represented the same integer. Driver and firmware versions matched exactly.

The synthetic question asked for seventeen plus twenty-five as a decimal number. The recovered text was `42.0`. The original literal-string check for `42` returned false. The SHA-256 of `42.0` matches the recovered completion digest below. The contract paid for metered delivery, with no condition on arithmetic correctness.

| Evidence | Observed value |
|---|---|
| [Channel funding](https://sepolia.basescan.org/tx/0x47f3a00b44965bd656277ee2c850a4f71929416f8738de28bd35359aac4ef919) | 0.001 test USDC |
| [Paid claim](https://sepolia.basescan.org/tx/0x9f1397c8cce0abe510cae6a0b3c8c3c60dea600a6f4cff0b14f4b20c8a2505e0) | Base Sepolia block 71003420, 43 input tokens × 1 plus 5 generated tokens × 2 = 53 micro test USDC credited to the seller |
| Buyer and claim submitter | `0xE51D7fC6d33445aE9a361717A2FEB2E2603B71E6` |
| Seller | `0x2E58DB06a32EAF5Bb9969cF118d6E88Aefdf5AC1` |
| Worker and buyer source revisions | `a52812d` and `346ddc6` |
| Model manifest | `sha256:4721e7e0495c9c8cc2ce86f048afbdb1f49c68b8d174495864ddab3e0aeff8e7` |
| Container image | `sha256:4b3db94451b238855e0169339cde4012d107c4ee58d9a4053b4d5719b6abebec` |
| Effective settings | `sha256:7a8fa9083bf90adb2e90ffa187f2f3c2d123b61192f68e674eff9a30cf134eab` |
| Proof reference | `193959e2d12caae5e66359e1bcc14cbcdece5f70c1afcda25382253197d3788d` |
| Job | `92083f167b260dcc026126815d1ed0776752444e21907a2dae75f9eb886c9c73` |
| Completion SHA-256 | `53519e43db90bd08ff4459fd23fc944324ffb7d8f542ccc0b44257afea2ef525` |

With the tunnel closed, a fresh buyer process recovered the encrypted delivery from the chain and verified the signed result with its retained reader key and approval. The buyer relayed this first claim itself. A block explorer shows settlement. Checking the private execution statement requires the buyer's records. No mainnet funds were used or withdrawn.

## What counts as success

The buyer must approve the workload before sending a request. One nonzero settlement must credit the intended seller. A fresh process must retrieve the encrypted completion from that settlement and verify the model, settings, request, usage and execution signature without a working inference endpoint. A successful warmup, a standalone quote, a funded channel or an Anvil transaction alone does not qualify.

## Trust and evidence

The independent buyer policy pins [Qwen2.5-7B-Instruct](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/tree/a09a35458c702b33eeacc393d103063234e8bc28), its [file inventory](../../conformance/qwen-7b-candidate.json), the [normalized vLLM profile](qwen_engine.py), the approved container digest and the [testnet deployment](../../deployments/base-sepolia.json). The image contains the bootstrap code and manifest. At boot the worker downloads only the approved files, checks SHA-256 and sizes, parses and verifies the complete snapshot, makes it read-only to the inference account, and drops privileges. It initializes one CUDA engine with no CPU offload, prefix cache or remote model code. A scheduler check rejects a mismatch in effective sampling parameters. The worker warms up before it accepts an order.

The buyer sends a fresh random challenge. The worker generates new encryption, meter and execution keys. It requests NVIDIA evidence with a nonce derived from the challenge, those public keys, settings, model and proposed runtime digest. It then asks the Confidential Space launcher to bind that profile, the NVIDIA evidence and a fresh proof key into a [Google-signed token](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims). The buyer verifies Google's signature, production status, project, image, nonce, proof key, TDX and single-H100 claims. The buyer also appraises the raw NVIDIA evidence locally with NVAT, including the nonce, measurements, certificates and revocation checks, and compares the hardware identity across both sources.

The buyer authorizes a maximum of 1,000 micro test USDC. The rates are one micro unit per input token and two per generated token. The buyer encrypts the request to the verified worker key. The worker verifies the signed voucher and channel commitment, runs generation, signs the result and usage, encrypts the package to the buyer and signs a meter receipt. The buyer also acts as the transaction relayer in this trial. The existing channel checks signatures, bounds and package commitments. It cannot verify the semantic quality of an answer or inspect the encrypted execution statement.

The recovery process needs the retained reader key, authorization record and settlement reference. The buyer keeps the verified Google and NVIDIA evidence in its private authorization file, alongside the synthetic input, the challenge, the time of verification and a snapshot of Google's public keys. Never publish that file. The key snapshot alone cannot establish trust in historical keys. Recovery checks the evidence digest against the signed statement. It does not appraise expired evidence as fresh or repeat historical revocation checks.

Recovery reads transaction input and events from Base Sepolia, checks canonical inclusion, recovers the package, verifies both signatures and compares the billed amount. The demo keeps no plaintext completion in its recovery files. Public observers can see timing, wallet addresses, cost, token counts and encrypted package length.

## Effective settings

The approved profile uses vLLM 0.8.5 V0 on one CUDA device, BF16, one sequence, a 4,096-token context, no prefix caching and no tools. It uses greedy decoding with temperature 0, top-p 1, top-k −1 and a 32-token output limit. The output token count comes from the engine and can include a stop token that disappears from the rendered text.

The [pinned generation configuration](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/blob/a09a35458c702b33eeacc393d103063234e8bc28/generation_config.json) lists two end tokens. [vLLM merges the secondary token](https://github.com/vllm-project/vllm/blob/v0.8.5/vllm/sampling_params.py#L460-L484) into the stop list even when using vLLM sampling defaults. The scheduler guard requires the primary token 151645, the additional stop token 151643 and exactly that combined set. The buyer commits to the [full settings object](qwen_engine.py) using SHA-256 of compact, sorted-key JSON.

## Reproducing the workload

The builder expects a clean directory containing this source tree under `protocol/`. Keep wallet and buyer state outside the image. Use a fresh dedicated testnet buyer and seller. The seller address in the measured receipt policy is fixed to this experiment. A different seller requires rebuilding the worker and approving that new digest.

- Start with Linux amd64 `vllm/vllm-openai@sha256:6cf9808ca8810fc6c3fd0451c2e7784fb224590d81f7db338e7eaf3c02a33d33`.
- Extract NVIDIA [NVAT 2.1.0](https://developer.download.nvidia.com/compute/nvat/redist/redistrib_2.1.0.json) for Linux x86_64 into `layer/opt/nvat`. Check the archive SHA-256 against the published manifest. Use a separate trusted native verifier on the buyer device.
- Install Linux CPython 3.12 wheels under `layer/opt/timp/libs`. The direct requirements are eth-utils 5.3.1, eth-abi 5.2.0, eth-hash with pycryptodome 0.7.1, PyNaCl 1.6.2 and coincurve 21.0.0. Review all transitive packages before trusting a rebuild.
- Run [the allowlisted overlay builder](build_qwen_layer.py) with a fresh output tar path. Append the layer to the base, set working directory `/opt/timp`, user `0:0`, TCP port 22 and entrypoint `["python3","-I","-B","-u","/opt/timp/qwen_worker.py"]`. The experiment allows serial logs during bootstrap and redirects output to the null device before serving requests.
- Compare base layers and uncompressed layer hashes, image configuration and registry manifest digest before launch. Use production Confidential Space with TDX, one H100, Secure Boot and IAP-only ingress. Give the service account only repository reader and Confidential Space workload permissions during the trial. Set a cloud-enforced deletion deadline and auto-delete its disks.
- The Studio buyer uses an IAP tunnel on loopback TCP 23491. See [the testnet-only buyer](qwen_buyer.py) for the three modes. The pay operation always obtains fresh evidence. Recovery uses a separate process and no tunnel.

## Limits

Google appraises the CPU and launcher. NVIDIA supplies the GPU trust material. This design relies on that hardware, firmware, the reviewed runtime and the buyer's local policy. It does not prove each GPU instruction, exclude side channels, independently verify raw Intel collateral, guarantee output determinism, or establish tenant isolation over repeated use. The measured application has network access for model bootstrapping. Offline flags and discarding logs do not prove network confinement or zero retention. This is a one-order test with a fixed synthetic prompt and no public service.
