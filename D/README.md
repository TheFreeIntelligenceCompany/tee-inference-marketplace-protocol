# Phase D — Market design and interoperability

Two providers independently advertise the same model identity and compete on signed prices. A loopback buyer proxy challenges the selected provider, reserves a signed spending cap, verifies a scoped completion receipt, debits actual usage, and returns an OpenAI-shaped response. This experiment uses synthetic tokens, a software attestation authority, and an in-process fixture ledger. All paid flows use fixture units. The observed timings measure a single host without model or GPU execution. The optional engine smoke runner requires an existing local engine.

## Run and inspect

Run these commands from the repository root using Node.js 22 or later. The independent D1 reference requires Python 3.

```sh
node --test D/test/*.test.mjs
node D/bench.mjs
python3 D/reference_model_id.py
node D/demo.mjs
```

The local Node suite contains 15 tests. The separate [D5 CPU engine trials](engine-trials/README.md) use published engine builds and a pinned model.

In a second terminal, run the following against the default port. Set `MARKET_PORT=0` to choose a free port, `MARKET_KEY` to choose a fixture Bearer token, and `MARKET_DISCOVERY` to choose `http`, `address-hints`, or `finalized-snapshot`. The demo prints the actual endpoint and canonical model ID.

```sh
curl -sS http://127.0.0.1:8787/v1/models \
  -H 'Authorization: Bearer fixture-local-key'

curl -si http://127.0.0.1:8787/v1/chat/completions \
  -H 'Authorization: Bearer fixture-local-key' \
  -H 'Content-Type: application/json' \
  -d '{"model":"fixture/model","messages":[{"role":"system","content":"Synthetic prefix"},{"role":"user","content":"Example request"}],"max_completion_tokens":32}'

curl -sN http://127.0.0.1:8787/v1/chat/completions \
  -H 'Authorization: Bearer fixture-local-key' \
  -H 'Content-Type: application/json' \
  -d '{"model":"fixture/model","messages":[{"role":"system","content":"Synthetic prefix"},{"role":"user","content":"Another synthetic request"}],"stream":true,"stream_options":{"include_usage":true}}'
```

A stock OpenAI client can use `http://127.0.0.1:8787/v1` as its base URL and the fixture token as its API key for models and text chat completions. The proxy accepts one text choice, role/content messages, one of `max_completion_tokens` or `max_tokens`, optional `temperature`, and optional SSE with `stream_options.include_usage`. The proxy caps JSON inputs at 128 KiB and the output-token limit at 4,096. SSE is buffered until the whole completion verifies and settles. The fixture engine emits fixed text and ignores sampling controls. Unsupported API routes or parameters fail explicitly. The response headers `x-fixture-provider` and `x-fixture-charge` expose the selected provider and charged units for inspection.

```mermaid
sequenceDiagram
    participant Client
    participant Buyer as Buyer proxy
    participant Provider
    participant Ledger as Fixture ledger
    Client->>Buyer: Chat completion
    Buyer->>Provider: Fetch signed quote and challenge session key
    Provider-->>Buyer: Quote and signed fixture evidence
    Buyer->>Ledger: Reserve signed maximum
    Buyer->>Provider: Send scoped authorization and prompt
    Provider->>Ledger: Consume authorization once
    Provider-->>Buyer: Completion and signed usage receipt
    Buyer->>Ledger: Settle verified usage and release unused cap
    Buyer-->>Client: Verified JSON or buffered SSE
```

## D1. Model standardization

**Hypothesis.** Providers with identical artifacts can derive the same identifier without a model registry. Each identity can cover changes in the weights, architecture, tokenizer, chat template, and quantization.

**Experiment.** [identity.mjs](identity.mjs) hashes every declared file using SHA-256 and records its relative path, role, length, and digest. The sorted descriptors and quantization scheme enter a versioned manifest. The v1 canonical format specifies lexically ordered ASCII object keys, safe integers, UTF-8 scalar strings, compact JSON, and a hash input of `market.model.v1` followed by NUL and the manifest bytes. Array order is material. A Python reference groups the same bytes independently. The fixture ID is `sha256:3c9b291db3b51d0b35463af0169e9622c8b99891733eb27551015588954c3f67`. The format takes inspiration from canonical JSON and OCI descriptors. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785), [OCI content descriptors](https://specs.opencontainers.org/image-spec/descriptor/).

**Result and decision.** File enumeration order and independent language implementations matched. The tests changed weight bytes, descriptor lengths and quantization, and rejected missing roles, duplicate paths, traversal, and symbolic links. Local hashing for the 32 MiB weight fixture measured 18.0 ms median and 19.2 ms p95 in 20 samples. Adopt a content-addressed model manifest with an independent runtime ID. Maintain model aliases as buyer-local selectors. Real manifests need standard files for model families, including full shard indexes, generation settings, adapters, and remote-code dependencies when applicable. The measured loader must bind the bytes actually used and prevent post-hash modification or substitution. Antseed's endpoint fingerprinting is an independent behavioral signal. [Antseed model verification](https://antseed.com/docs/model-verification/).

## D2. Provider discovery

**Hypothesis.** A common signed offer format can preserve authenticity while buyers choose different ways to find endpoints.

**Experiment.** [discovery.mjs](discovery.mjs) verifies seller identity, origin, model and runtime IDs, rate bounds, expiration, and a monotonic sequence. It accepts the identical current quote again to support multiple uses before expiry. Actual loopback HTTP transfers announcements. An in-memory model simulates model-topic address hints and another simulates a pre-finalized registry. The address service carries endpoints and the registry binds seller IDs to origins. Antseed provides a real reference design using a BEP 5 DHT as an address directory and HTTP for signed seller metadata. Its bootstrap nodes and topic choices are specific to Antseed. [Antseed discovery](https://antseed.com/docs/discovery/), [BEP 5](https://www.bittorrent.org/beps/bep_0005.html).

| Discovery path | Prototype measurement, median / p95 | Deployment trade-off |
| --- | --- | --- |
| Signed HTTP from configured origins | 0.80 / 1.39 ms | Few moving parts. Buyers need independent sources or configuration for initial addresses. |
| In-memory topic hints followed by signed HTTP | 0.68 / 1.06 ms | A real DHT introduces bootstrap, poisoning, eclipse, and Sybil concerns. Discovery topics reveal model interest to participating nodes. |
| In-memory finalized registry followed by signed HTTP | 0.63 / 0.93 ms | A real contract adds write fees, finality and RPC dependencies. Registration gives a durable key binding. |

**Result and decision.** Each path enrolled both providers. Tests rejected altered rates, endpoint/key mismatch, expired quotes, and sequence rollback. All timings comprise 100 iterations on loopback. The three rows share the same HTTP and verification path and give no estimate of DHT or chain performance. Use a signed HTTP quote as the common artifact. Evaluate DHT hints for open discovery and optional finalized registration for durable seller identity. Keep frequent price and capacity updates off-chain. Persist sequence floors across restarts in a multi-host version and pin the routing policy to the intended verification and settlement domains. A valid signature authenticates the advertiser, while real capacity and runtime eligibility need additional evidence.

## D3. Competitive pricing

**Hypothesis.** Multiple providers can compete at low load and divert demand as capacity fills, while a buyer's in-flight spending terms stay fixed.

**Experiment.** Each provider quotes integer input, cached-input and output prices. The fixture raises each base rate by a factor of `1 + 2 × utilization²` and rounds up. The quote includes occupied slots and capacity. A selected request binds the quote digest into both the wallet signature and receipt. The proxy counts input, uses the maximum requested output, and assumes every input token is cold when it reserves funds. [Antseed routing policies](https://antseed.com/docs/gateway/routing/).

**Result and decision.** At 0/2 background slots the lower-base provider won 20 of 20 requests. At 1/2 and 2/2 background slots the second provider won 20 of 20 in each case. Under synchronized four-request bursts, only two requests per burst typically succeeded even with idle capacity on the other provider. Quotes were accurate when issued but did not reserve slots. Bind rates and maxima to each request, keep load-based rate curves provider-specific, and add pre-disclosure slot admission in the next experiment. An attestation failure can trigger pre-disclosure fallback. Once a prompt has been sent the fixture stops on failure and restores the local hold. Production economics still depend on demand elasticity, admission incentives, rate manipulation, and buyer-observed service quality.

## D4. Cache economics

**Hypothesis.** Cache affinity can save money while keeping prompt-derived routing hints private and preserving price competition.

**Experiment.** [market.mjs](market.mjs) computes a buyer-local keyed HMAC over the provider, model, runtime, and all messages before the final message. Predictions expire after 30 seconds and are held in a bounded map. The routing bonus is capped at 10% of the cold spending bound. A separate per-buyer, per-provider, per-model, per-runtime salt goes only into the selected engine request. The offered cache price is applied to the execution receipt's cached-input count. The synthetic engine keys each cached prefix by both its structured messages and the salt. Real vLLM uses block-prefix hashes and exposes cache salting. SGLang uses RadixAttention and its OpenAI chat adapter forwards `cache_salt`. [vLLM prefix caching](https://docs.vllm.ai/en/v0.31.0/design/prefix_caching/), [SGLang RadixAttention paper](https://arxiv.org/abs/2312.07104), [SGLang request adapter](https://github.com/sgl-project/sglang/blob/main/python/sglang/srt/entrypoints/openai/serving_chat.py).

**Result and decision.** Repeating a prefix with the same seller produced 41 credited input tokens and reduced the example charge from 306 to 183 fixture units. The price sweep switched suppliers even with a lower projected warm bill, making the trade-off between savings and switching visible. Tests verified hint scoping, expiration, forged receipt rejection, and absence of salt and prompt fields in discovery. Adopt buyer-local scoped affinity as optional routing metadata. The selected seller learns the stable namespace and can link requests in it. The fixture trust model leaves plaintext and timing observable on the local transport. A valid signature can bind what the engine reported. Evidence of a real cache hit requires authenticated tracking of reuse in the measured execution path. Shared KV stores, public prompt hashes, and transferring cache entries across providers are outside this experiment.

## D5. Provider integration

**Hypothesis.** A small sidecar can integrate ordinary text inference with minimal engine changes. Sufficient evidence for payment requires metering and identity within the attested boundary.

**Experiment.** [engine.mjs](engine.mjs) invokes the OpenAI Chat Completions endpoint of either engine, sets completion limits and cache salt, and maps the response to prompt, output, reasoning, and cached counts. Reasoning is a subset of completion tokens and billed once. The default transport smoke normalizes omitted cache or reasoning details to zero. For cache-priced traffic, set `requireCacheReport: true` in the `httpEngine` options. Strict mode accepts an explicit integer zero or an in-bounds hit and rejects missing, null, fractional, negative, or impossible cached counts before a receipt can be generated. This prevents charging an unknown cache hit at the full uncached rate when the engine omits the field. Enable `--enable-prompt-tokens-details` in vLLM or `--enable-cache-report` in SGLang and exercise both cold and warm requests before accepting priced cache work. Conflicting reasoning counts, inconsistent usage, and unsupported output types also fail. [vLLM OpenAI-compatible server](https://docs.vllm.ai/en/latest/serving/online_serving/openai_compatible_server/), [SGLang OpenAI-compatible APIs](https://docs.sglang.io/docs/basic_usage/openai_api), [SGLang server arguments](https://docs.sglang.io/docs/advanced_features/server_arguments).

A separately available, unauthenticated loopback server with a compatible chat model can be sampled with these optional commands. For SGLang, launch with `--enable-cache-report` to inspect warm-prefix reporting. The runner uses two synthetic prompts under one fresh salt and reports usage without printing the completion content.

```sh
node D/smoke-engine.mjs vllm http://127.0.0.1:8000 local-model-alias
node D/smoke-engine.mjs sglang http://127.0.0.1:30000 local-model-alias
```

**Result and decision.** The loopback fixture adapter medians were 0.16 ms per request across 100 samples per kind. Separate live CPU trials served the pinned SmolLM2-135M-Instruct checkpoint through vLLM 0.35.0 and SGLang 1.0.0. The A/A/B/B/A salt sequence reported 0/384/0/384/384 and 0/475/0/475/475 cached tokens, respectively. Both engines reported 476 input, 13 output, and zero reasoning tokens for each completion. Testing against actual GPU-hosted vLLM, SGLang, Antseed, and dstack remains open. Keep transport adapters outside engine forks. For verified inference, put the measured loader, trustworthy scheduler and cache observations, and receipt signer inside the evidence boundary. A dstack deployment can supply a measured guest and application plus attestation-bound TLS. Antseed's verifier has separate seller, downstream GPU, and runtime claims, which a buyer policy can require independently of the advertised badge. The integration must bind the actual GPU worker(s), loaded model, and session channel to one request. [D5 live CPU trials](engine-trials/README.md), [dstack security model](https://github.com/Dstack-TEE/dstack/blob/next/docs/security/security-model.md), [Flashbots dstack verification walkthrough](https://collective.flashbots.net/t/verifying-tee-applications-a-practical-walkthrough-with-dstack/5023), [Antseed verification claims](https://antseed.com/docs/verify-tee/).

## D6. Buyer integration

**Hypothesis.** A small OpenAI-compatible adapter can keep wallet, provider selection, verification, and payment outside the application client.

**Experiment.** [protocol.mjs](protocol.mjs) implements authentication, discovery, ranked candidate verification, and response translation. The fixture verifies fresh evidence before exposing a prompt. The authority signs a challenge, seller identity, origin, model, runtime, executable measurement, policy epoch, and per-provider session key. A one-use wallet authorization binds the fixture ledger, selected quote, provider, model, runtime, request digest, expiration, and spending cap. The receipt signs the request and result digests. The verifier checks policy again before settlement. [market.mjs](market.mjs) handles concurrent reservations in one in-memory ledger and returns the unused amount on settle. Antseed demonstrates a buyer proxy with provider discovery and cumulative, capped payment on Base. [Antseed protocol overview](https://antseed.com/docs/lightpaper/).

**Result and decision.** Loopback tests exercised discovery, authentication, JSON and SSE, signed receipts, distinct payouts, remaining-balance accounting, invalid evidence fallback, tampered and impossible usage rejection, quote scope, cap enforcement, replay protection, and cancellation before settlement. At sequential load with an 8 ms synthetic engine delay, median end-to-end latency was 13.1 ms and p95 was 14.1 ms across 100 calls. One- and two-request bursts completed 45 of 45 requests combined. Four-request bursts completed 30 of 60 and returned 502 on the remainder. The result highlights admission contention and gives no GPU latency estimate. Keep the proxy interface and move production semantics to a measured, channel-bound verifier and an escrow adapter. The current wallet is ephemeral Ed25519, with an authority and ledger shared by the fixture process. There is no live token, chain transaction, contractual recovery, process persistence, TLS, or verified incremental stream. A client that disappears after local settlement can lose the response. Cross-process delivery and payment need B/C's validated exchange and recovery design.

## D7. Protocol governance

**Hypothesis.** Any publisher can distribute a content-addressed runtime. Buyer policies can independently require reproducibility evidence, fresh policy, and minimum platform requirements.

**Experiment.** [governance.mjs](governance.mjs) packages fixed source files in a deterministic byte format. The runtime manifest binds the package digest, source digest, recipe, platform, and synthetic runtime measurement. The same host builds from two distinct source directories, and two keys endorse the matching result. Runtime submission accepts any caller with the required distinct endorsements. The buyer instantiates a 2-of-3 builder policy and separately a 2-of-3 policy-publisher quorum. The latter versions valid platforms and irreversible revocations. It rejects expired policy metadata and monotonically advances the accepted epoch. [Reproducible Builds definition](https://reproducible-builds.org/docs/definition/), [SLSA Build provenance](https://slsa.dev/spec/v1.2/build-provenance), [The Update Framework specification](https://theupdateframework.github.io/specification/latest/).

**Result and decision.** Copying the sources to independent directories yielded byte-identical packages on this host. Duplicate or insufficient signers, inconsistent build claims, policy rollback, revocation removal, and expired policy failed. Revocation blocked requests before disclosure and blocked settling an in-flight response on an obsolete epoch. Fixture packaging measured 0.044 ms median and signing plus checking two policy endorsements and admitting a runtime took 0.31 ms median across 100 samples each. Keep runtime publication open and let buyers choose builder witnesses, a policy quorum, and an attestation policy. Independent rebuilds must use distinct build infrastructure and bind pinned toolchain inputs and the booted image. A production policy needs durable epoch floors, transparency, witness rotation, revocation distribution and incident response, plus platform security versions and collateral validation. Buyers who choose the same small quorum share its compromise and availability assumptions.

A separate cross-environment build produced byte-identical 465-byte fixture bundles on macOS arm64 with Node 26.13.1 and Linux arm64 with Node 22.23.5. The second build used a digest-pinned, network-isolated container and fresh input directory. Both environments used the same source and operator. This exercises platform and toolchain portability, while independent production witnesses and measured boot remain open. Run `D/build-trials/check.sh` to compare the complete bytes. [Recorded build](build-trials/result.json)

## Integration contracts and remaining evidence

| Boundary | Implemented interface | Evidence still required |
| --- | --- | --- |
| A → D | `verifier.attest(offer, challenge, { now, signal })` and `verifier.verify(...)` in [protocol.mjs](protocol.mjs) | CPU and per-GPU vendor evidence, channel binding, loaded model identity, real cache metering and quote lifecycle |
| B → D | Wallet authorization payload and the `reserve`, `begin`, `settle`, and `release` semantics in [market.mjs](market.mjs) | Contract/channel implementation, authenticated delivery and charging, on-chain finality, and token-denominated vouchers |
| C → D | Request IDs, one-use admission, fail-closed status codes, and pre-settlement cancellation tests | Persistent recovery, idempotent results across restarts, fair disconnect handling, and dispute privacy |

[benchmark.json](benchmark.json) is the measured fixture run. Each timed loop skips five warmup iterations. The live CPU engine measurements are recorded separately in [engine-trials/result.json](engine-trials/result.json).
