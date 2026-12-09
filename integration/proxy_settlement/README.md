# Loopback chat through signed inference and hybrid settlement

Two requests to an authenticated `POST /v1/chat/completions` endpoint ran the pinned Phase A CPU model, returned buyer-verified responses before any settlement write, and settled later through the hybrid escrow. An independent Node client read the actual HTTP bodies and checked their usage with Phase D's completion normalizer. After that client exited, a relay settled both jobs and a reader reconstructed the same responses from canonical contract events. [Recorded evidence](result.json)

| Synthetic user message | Assistant response | Prompt / visible / reasoning tokens | Authorized / settled in micro-USDC |
|---|---|---|---|
| red blue | blue green gold red | 2 / 4 / 1 | 26 / 18 |
| gold green red | green gold red blue | 3 / 4 / 1 | 29 / 21 |

## Reproduce

With uv, Node.js 22+, Forge and Anvil installed, run the following from the repository root. An initial setup may fetch pinned Python dependencies and solc 0.8.28. All application traffic stays on loopback, uses fresh keys and terminates with the experiment. The default prints fresh results. Add `--out /path/to/result.json` to save them.

```sh
./integration/proxy_settlement/run.sh
```

## Trust and accounting

- The model pin includes weights, tokenizer, quantization, runtime settings and Phase A loader code. The gateway checks a fresh software CPU/device evidence fixture and binds the usage signing session to that model. Its request commitment includes a private random salt, prompt, channel, generation policy and spending ceiling.
- The buyer wallet signs and durably reserves a bounded voucher before the provider reserves capacity and calls the model. The gateway permits a single user message, one to three vocabulary tokens, temperature zero, five generated tokens, one hidden reasoning token and a nonstreaming response. The API rejects a wrong bearer, unknown model and unsupported generation limit before inference.
- Phase A signs the request ID, model, input, cached input, visible output, reasoning count and visible-token digest. The adapter verifies that signature and renders the signed token IDs through the pinned vocabulary. OpenAI's completion count includes reasoning. The four billable buckets are uncached input, cached input, visible output and reasoning. A signed one-token reasoning count therefore appears once in the debit. The hybrid's secp256k1 key commits to the encrypted packet containing both the HTTP body and Phase A evidence.
- The buyer's gateway verifies both EIP-712 signatures and commitments, decrypts the outbox package, checks the Phase A meter and renders the result before sending the HTTP reply. The test requires an unchanged block number across both requests. Chain state reads still occur during authorization.
- The provider's later relay transaction publishes both jobs. The reader verifies the same signed meter, checks exact equality with the JSON responses observed by the client, and compares each event amount to the authenticated counts and the response's price header. A modified reasoning count fails signature verification. From a funded 100 micro-USDC, the provider withdrew 39 and the buyer withdrew the remaining 61 after expiry.

This is a thin local buyer-facing adapter with the nonstreaming response shape from Phase D. Phase D's current market proxy embeds its own synchronous fixture ledger and receipt scheme. The exercise reuses its response normalizer and directly connects the selected hybrid's wallet and proof checks. A single Python process holds the fixture execution session, receipt translation key and buyer gateway; separation or hardware custody of those keys remains untested. Both requests use cold inputs. The earlier cross-phase experiment covers a warm prefix. Gas competitiveness, live GPU attestation, public RPC finality and indefinite archive retention remain outside this run. [HTTP exercise](exercise.py) · [Client checks](chat_client.mjs) · [Phase A model](../../A/lab.py) · [Phase D response handling](../../D/engine.mjs) · [Hybrid settlement](../../designs/hybrid/README.md) · [Cold and cached meter integration](../README.md)
