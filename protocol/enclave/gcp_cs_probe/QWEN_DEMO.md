# One confidential Qwen order on Base Sepolia

This is a single-use experiment with a public arithmetic prompt and test tokens. It has no route from the production registry. Never submit private input to this experiment.

## What counts as success

The buyer must approve the workload before sending a request. One nonzero settlement must credit the intended seller. A fresh process must retrieve the encrypted completion from that settlement and verify the model, settings, request, usage and execution signature without a working inference endpoint. A successful warmup, a standalone quote, a funded channel or an Anvil transaction alone does not qualify.

## Trust and evidence

The independent buyer policy pins [Qwen2.5-7B-Instruct](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/tree/a09a35458c702b33eeacc393d103063234e8bc28), its [file inventory](../../conformance/qwen-7b-candidate.json), the [normalized vLLM profile](qwen_engine.py), the approved container digest and the [testnet deployment](../../deployments/base-sepolia.json). The image contains the bootstrap code and manifest. At boot the worker downloads only the approved files, checks SHA-256 and sizes, parses and verifies the complete snapshot, makes it read-only to the inference account, and drops privileges. It initializes one CUDA engine with no CPU offload, prefix cache or remote model code. A scheduler check rejects a mismatch in effective sampling parameters. The worker warms up before it accepts an order.

The buyer sends a fresh random challenge. The worker generates new encryption, meter and execution keys. It requests NVIDIA evidence with a nonce derived from the challenge, those public keys, settings, model and proposed runtime digest. It then asks the Confidential Space launcher to bind that profile, the NVIDIA evidence and a fresh proof key into a [Google-signed token](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims). The buyer verifies Google's signature, production status, project, image, nonce, proof key, TDX and single-H100 claims. The buyer also appraises the raw NVIDIA evidence locally with NVAT, including the nonce, measurements, certificates and revocation checks, and compares the hardware identity across both sources.

The buyer authorizes a maximum of 1,000 micro test USDC. The rates are one micro unit per input token and two per generated token. The buyer encrypts the request to the verified worker key. The worker verifies the signed voucher and channel commitment, runs generation, signs the result and usage, encrypts the package to the buyer and signs a meter receipt. The buyer also acts as the transaction relayer in this trial. The existing channel checks signatures, bounds and package commitments. It cannot verify the semantic quality of an answer or inspect the encrypted execution statement.

The recovery process needs the retained reader key and authorization record, including the original proof digest. It reads transaction input and events from Base Sepolia, checks canonical inclusion, recovers the package, verifies both signatures and compares the billed amount. The demo keeps no plaintext completion in its recovery files. Public observers can see timing, wallet addresses, cost, token counts and encrypted package length.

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
