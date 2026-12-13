# Live Qwen inference and settlement on Base Sepolia

Two single-use Google Confidential Space workers served one public arithmetic question each. In the second run the real Typo client received the signed result after a separate keeper settled the order. Both runs used Base Sepolia test USDC and the existing contract. This experiment is outside the standard registry. Keep private input off this deployment.

## Typo order on 13 December 2026 UTC

The buyer verified the production Confidential Space launch policy, the exact container digest, TDX and a single H100 in confidential mode. Its local NVIDIA verifier appraised the fresh report and matched the device number, driver and firmware to the Google claims. The buyer rejected the altered challenge, image digest and public key. The worker checked all model artifacts, loaded the approved Qwen revision and admitted the request under the fixed settings below.

The TIMP-enabled Typo binary printed `42`. The client compared its output with the decrypted delivery from the chain. After the private tunnel closed, a fresh buyer process recovered the same completion, usage and signed model, runtime, settings and proof reference from the settlement and its retained private state.

| Evidence | Observed value |
|---|---|
| [Channel funding](https://sepolia.basescan.org/tx/0xb841c4cd6fba12bc9d37429b9872a821bf5100e4ea553303752c362bf4fe02e4) | Buyer `0x23eF2E3C5887DB52a2549Ec9A30CeECc7b0859ef` deposited 0.001 test USDC |
| [Keeper claim](https://sepolia.basescan.org/tx/0xa7a26f36b2ec0f0dbe2164e90d77fb0802abdfe048de215a1b2efa12025c8ce9) | Block 71007961, submitted by `0x2639Cf71f39365fcD17BA356616D64E3F1d28286` |
| Charge | 50 input tokens × 1 plus 3 generated tokens × 2 = 56 micro test USDC |
| Seller | `0x2E58DB06a32EAF5Bb9969cF118d6E88Aefdf5AC1` |
| Worker and client source revisions | `b961fe4` and `7fc4721` |
| Model manifest | `sha256:4721e7e0495c9c8cc2ce86f048afbdb1f49c68b8d174495864ddab3e0aeff8e7` |
| Container image | `sha256:0a9a6dde2a28835d1519d5be33bc3b88e056135f1ca91cce54845dfd99cc32d1` |
| Effective settings | `sha256:a08440418e1b691e13917f27486508d492d7319e870527a0605287d6c67632f4` |
| Proof reference | `30d2fb6480c18f754147cd11b13a62dfbeed8b6d925e733a8955fdc493b95bcf` |
| Job | `44408dc0040424cd29e04dc2d350d7bcd445bbd6112b94adab78c8939c22c4d7` |
| Completion SHA-256 | `73475cb40a568e8da8a045ced110137e159f890ac4da883b6b17dc651b3a8049` |

Two additional checks used public data from the keeper's transaction. An unrelated reader key failed authenticated decryption. Before the voucher expired, a read-only simulation of the same claim reverted with `InvalidOrPaidJob`. No duplicate transaction was sent.

## First order with the buyer relaying its own claim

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

## Seller payout and buyer refunds

The [seller payout](https://sepolia.basescan.org/tx/0xd9ffb48f6a8ee137a70713faac664c4fef6e06e5b73645aaca96973680ad90e4) in block 71009940 moved all 109 micro test USDC to the seller's wallet. The [payout helper](qwen_payout.py) verified the seller's balance increase and zero remaining credit. The first buyer supplied [test ETH for the seller's gas](https://sepolia.basescan.org/tx/0x186c4054c5ac593e7a13a948483bf6ee51c504d12d8183978995155a14892017). The deployed contract reverted on both relayed-withdrawal view calls. That preflight sent no transaction. The seller used its own key to call `withdraw()` directly.

The [refund helper](qwen_refund.py) checks that the channel expired, the intended job was paid and the caller owns the channel. It checks the resulting credit and wallet balance change. The first buyer [closed its channel](https://sepolia.basescan.org/tx/0xdf6b29285fd5566e48b8d391df5cebda6dec48dae0b8e9a83d1193aa4a7052bd) and [withdrew 947 micro test USDC](https://sepolia.basescan.org/tx/0x085cefc9d6548d576cfb8f39fe6ca1e13b93d38f918368e16cd6a37c8eb6849f).

The Typo buyer [closed its channel](https://sepolia.basescan.org/tx/0x4ca73738617399b90a589fc3bbb90b40b1176d6179bef4e143548589fa6d7e92) and [withdrew 944 micro test USDC](https://sepolia.basescan.org/tx/0xc07e84331b44d7992a5d21945023b968f021198825d9384943aecdbb2a59bdd2). Both channels are closed. The original deposits totaled 2,000 micro test USDC. The two refunds totaled 1,891 and the seller withdrew the remaining 109. The test wallets paid network fees separately in test ETH.

## What counts as success

The buyer must approve the workload before sending a request. One nonzero settlement must credit the intended seller. A fresh process must retrieve the encrypted completion from that settlement and verify the model, settings, request, usage and execution signature without a working inference endpoint. A successful warmup, a standalone quote, a funded channel or an Anvil transaction alone does not qualify.

## Typo, provider and keeper test procedure

The [Typo adapter](qwen_typo.py) launches the TIMP-enabled Typo client from revision `10b9cde3c19e11a0e556f195d533060281d484fc` with a temporary configuration directory. Its only input is the public arithmetic question. Tools, extensions, local context files and saved sessions are disabled. The adapter binds a random loopback port, sets a single-use bearer token for the child and accepts only the exact expected OpenAI request. Preflight validates the real client request and deliberately declines generation before any payment.

| Participant | Responsibility in this experiment |
|---|---|
| Typo and buyer | Typo sends the system and user messages. The local buyer checks the exact request, pins the worker profile, appraises both proofs, authorizes the job and funds the channel. It checks the signature, content and charge before handing off settlement. |
| Provider | The workload on Google Cloud renders the approved system message and user question with the verified tokenizer. It generates the result, signs the execution statement, encrypts the answer and signs the usage receipt. The seller is the beneficiary specified in the channel. |
| [Keeper](qwen_keeper.py) | A second process with its own testnet key checks the public order identifiers, signatures, channel terms and unused balance, then submits the encrypted claim. It receives the envelope on standard input. It needs neither the prompt nor the buyer's decryption key. |
| Protocol | The existing contract checks authorization, receipt and price, records the job as paid, credits the seller and emits the encrypted recovery data. The buyer checks the transaction sender and retrieves the delivery from the chain before returning the answer to Typo. |

The Typo image appends `--typo` to the measured entrypoint. The client appends its working directory to the system message, so the buyer and engine commit to that exact message using the fixed directory `/`. Typo reserves 4,096 tokens when its context window is known. At 4,096 this reduced the requested maximum to one. The isolated client configuration therefore leaves the context window unspecified and explicitly requests 32 output tokens. The worker enforces the 4,096-token window. The adapter rejects any other maximum. It returns a buffered, verified result in server-sent event format. It does not release partial tokens before settlement.

The buyer and keeper run under the same Studio operating system account. Different keys and processes demonstrate distinct transaction roles. This does not test independent operators, filesystem isolation or unattended settlement if the buyer disappears before forwarding the claim. The adapter is deliberately limited to one order. It does not exercise discovery, general agent tool use, continuous streaming or the standard public provider registry.

## Trust and evidence

The independent buyer policy pins [Qwen2.5-7B-Instruct](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/tree/a09a35458c702b33eeacc393d103063234e8bc28), its [file inventory](../../conformance/qwen-7b-candidate.json), the [normalized vLLM profile](qwen_engine.py), the approved container digest and the [testnet deployment](../../deployments/base-sepolia.json). The image contains the bootstrap code and manifest. At boot the worker downloads only the approved files, checks SHA-256 and sizes, parses and verifies the complete snapshot, makes it read-only to the inference account, and drops privileges. It initializes one CUDA engine with no CPU offload, prefix cache or remote model code. A scheduler check rejects a mismatch in effective sampling parameters. The worker warms up before it accepts an order.

The buyer sends a fresh random challenge. The worker generates new encryption, meter and execution keys. It requests NVIDIA evidence with a nonce derived from the challenge, those public keys, settings, model and proposed runtime digest. It then asks the Confidential Space launcher to bind that profile, the NVIDIA evidence and a fresh proof key into a [Google-signed token](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims). The buyer verifies Google's signature, production status, project, image, nonce, proof key, TDX and single-H100 claims. The buyer also appraises the raw NVIDIA evidence locally with NVAT, including the nonce, measurements, certificates and revocation checks, and compares the hardware identity across both sources.

The buyer authorizes a maximum of 1,000 micro test USDC. The rates are one micro unit per input token and two per generated token. The buyer encrypts the request to the verified worker key. The worker verifies the signed voucher and channel commitment, runs generation, signs the result and usage, encrypts the package to the buyer and signs a meter receipt. The existing channel checks signatures, bounds and package commitments. It cannot verify the semantic quality of an answer or inspect the encrypted execution statement.

The recovery process needs the retained reader key, authorization record and settlement reference. The buyer keeps the verified Google and NVIDIA evidence in its private authorization file, alongside the synthetic input, the challenge, the time of verification and a snapshot of Google's public keys. Never publish that file. The key snapshot alone cannot establish trust in historical keys. Recovery checks the evidence digest against the signed statement. It does not appraise expired evidence as fresh or repeat historical revocation checks.

Recovery reads transaction input and events from Base Sepolia, checks canonical inclusion, recovers the package, verifies both signatures and compares the billed amount. The demo keeps no plaintext completion in its recovery files. Public observers can see timing, wallet addresses, cost, token counts and encrypted package length.

## Effective settings

The approved profile uses vLLM 0.8.5 V0 on one CUDA device, BF16, one sequence, a 4,096-token context, no prefix caching and no tools. It uses greedy decoding with temperature 0, top-p 1, top-k −1 and a 32-token output limit. The output token count comes from the engine and can include a stop token that disappears from the rendered text.

The [pinned generation configuration](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/blob/a09a35458c702b33eeacc393d103063234e8bc28/generation_config.json) lists two end tokens. [vLLM merges the secondary token](https://github.com/vllm-project/vllm/blob/v0.8.5/vllm/sampling_params.py#L460-L484) into the stop list even when using vLLM sampling defaults. The scheduler guard requires the primary token 151645, the additional stop token 151643 and exactly that combined set. The buyer commits to the [full settings object](qwen_engine.py) using SHA-256 of compact, sorted-key JSON.

## Reproducing the workload

For the historical worker sources use [the first build](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/tree/a52812d824f197fada6107df9b378b73701e0ec6/protocol/enclave/gcp_cs_probe) or [the Typo build](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/tree/b961fe4a118d48a13d82437a3056599d09df0137/protocol/enclave/gcp_cs_probe). Even a comment change in an included file changes the image digest. The builder expects a clean directory containing this source tree under `protocol/`. Keep wallet and buyer state outside the image. Use fresh dedicated testnet accounts. The seller address in the measured receipt policy is fixed to this experiment. A different seller requires rebuilding the worker and approving that new digest. The Typo buyer, keeper, refund and payout helpers also pin the experimental addresses. Update those pins when setting up another test.

- Start with Linux amd64 `vllm/vllm-openai@sha256:6cf9808ca8810fc6c3fd0451c2e7784fb224590d81f7db338e7eaf3c02a33d33`.
- Extract NVIDIA [NVAT 2.1.0](https://developer.download.nvidia.com/compute/nvat/redist/redistrib_2.1.0.json) for Linux x86_64 into `layer/opt/nvat`. Check the archive SHA-256 against the published manifest. Use a separate trusted native verifier on the buyer device.
- Install Linux CPython 3.12 wheels under `layer/opt/timp/libs`. The direct requirements are eth-utils 5.3.1, eth-abi 5.2.0, eth-hash with pycryptodome 0.7.1, PyNaCl 1.6.2 and coincurve 21.0.0. Review all transitive packages before trusting a rebuild.
- Run [the allowlisted overlay builder](build_qwen_layer.py) with a fresh output tar path. Append the layer to the base, set working directory `/opt/timp`, user `0:0`, TCP port 22 and entrypoint `["python3","-I","-B","-u","/opt/timp/qwen_worker.py"]`. The experiment allows serial logs during bootstrap and redirects output to the null device before serving requests.
- Compare base layers and uncompressed layer hashes, image configuration and registry manifest digest before launch. Use production Confidential Space with TDX, one H100, Secure Boot and IAP-only ingress. Give the service account only repository reader and Confidential Space workload permissions during the trial. Set a cloud-enforced deletion deadline and auto-delete its disks.
- The Studio buyer uses an IAP tunnel on loopback TCP 23491. See [the testnet-only buyer](qwen_buyer.py) for the three modes. The pay operation always obtains fresh evidence. Recovery uses a separate process and no tunnel.

## Full qualification checklist

The [run record](typo-acceptance.json) accounts for every item in the [49-case plan](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/2a844906b90417dfd3854b45a46d7e6cbac91130/protocol/conformance/qualification/acceptance_cases.csv). The [repository checker](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/2a844906b90417dfd3854b45a46d7e6cbac91130/protocol/conformance/qualification/check_acceptance.py) reports incomplete coverage. Seven cases have positive evidence for this specific order, eleven are blocked by the single-use profile and 31 were untested in this run. The hardware-only evaluation counts three of those seven. The checker classifies the four software checks as missing hardware evidence. Neither result qualifies the deployment.

| Scope | Evidence in this run | Next work |
|---|---|---|
| Hardware and model | H01, M01 and S01 cover the attested launch, verified model and correct seller credit. H06 exercised rejection of the wrong image digest in the buyer. | Run the missing and stale evidence, device mismatch, restart and revocation cases. Change one model artifact or engine option at a time and verify rejection before disclosure. |
| Privacy | P09 exercised correct and incorrect readers on a real delivery. The keeper used public fields and encrypted data, under the same host account as the buyer. | Measure and enforce outbound restrictions, inspect operator-visible diagnostics during faults and exercise isolation with two buyers. Test independent operators, partial streams and tool calls. |
| Settlement | S03 exercised the duplicate check by simulation. S11 verified recovery after disconnect. | Test buyer departure before handoff, durable seller delivery, keeper restart, uncertain transactions, cancellations and near-limit replies. Include a mixed batch and a legacy channel. |

## Tests and resource cleanup

On the Mac Studio at `f5f4777`, the full protocol Python suite passed 403 tests and skipped six environment-dependent tests. The five Linux loader cases then passed inside the restricted container, and the historical NVIDIA report and changed-nonce test passed with NVAT 2.1.0. The 34 Foundry tests passed under both normal and extended fuzz settings. The Go probe tests passed. Focused tests covered subsequent changes to the GPU identifier comparison, Typo settings, keeper, signed payout and refund. The Typo binary built with the locked dependencies. Its test filter selected zero TIMP-specific Rust tests, so the live binary run above supplies the direct integration evidence.

Three earlier workers stopped before any payment. Two rejected model download destinations, and the third rejected an incomplete stop-token profile during warmup. The final workers retained strict download, file digest and scheduler checks. The five H100 intervals from creation through confirmed deletion totaled approximately 36 minutes. At the observed [Spot rate](https://cloud.google.com/spot-vms/pricing) plus [confidential VM premium](https://cloud.google.com/confidential-computing/confidential-vm/pricing) of about $7.03 per hour combined, this series used an estimated $4.19 in GPU VM compute. This excludes earlier experiments, staging, disk, networking and retained image costs. It is not an invoice.

The project inventory was empty for instances, disks and reserved addresses after removal. Checks on the project and private repository showed no remaining temporary grants for the test service account. The account, private images and repository remain available. No public service was launched.

## Limits

Google appraises the CPU and launcher. NVIDIA supplies the GPU trust material. This design relies on that hardware, firmware, the measured software and the buyer's local policy. The approved loader and engine enforce the manifest and settings. The signed hardware reports alone cannot establish what every GPU instruction did. The trials did not independently verify raw Intel collateral, exclude side channels, guarantee output determinism or establish tenant isolation over repeated use. The measured application has network access for model bootstrapping. Offline flags and discarding logs do not prove network confinement or zero retention. On-chain checks established canonical inclusion at recovery time. Longer-term finality and behavior across reorganizations require separate checks.
