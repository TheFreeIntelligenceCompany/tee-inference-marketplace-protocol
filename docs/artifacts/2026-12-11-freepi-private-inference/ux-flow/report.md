# UX Flow Critique: Freepi Private Inference mockup (2026-12-11)

Mockup: `../index.html` (7 screens). Static mockup, not deployed. Critics: three Opus agents (two journey critics and one redundancy critic) working from the screenshots in `../shots/`. No GitHub issues were filed, because this is a design review.

## Run summary

| Metric | Value |
|---|---|
| Journeys critiqued | 3 (J1 understand, J2 get it running, J3 try without installing) |
| Evidence | Desktop screenshots of all 7 screens, plus the Overview at 390 px |
| Verdicts | 0 minimal · 0 acceptable · 3 convoluted |

Note: one critic saw an empty settlements table in the phone screenshot. That screenshot was taken before a fix; the table now stacks into rows on phones.

## Friction scorecard

| Journey | Steps (actual/ideal) | Needless decisions | Dead ends | Verdict |
|---|---|---|---|---|
| J1: What is this, and should I trust it? | 3/3 to read, 6+ to try | 2 (two hero buttons, four tabs) | 1 ("Try the playground" leads to a setup wall) | convoluted |
| J2: Send my first private prompt | 7+/4 | 4 (hero button, CLI/Python/MCP tabs, one provider, a model menu with one option) | 2 hard ones (see blockers) | convoluted |
| J3: Try it without installing | 3+/2, then 6 steps of replay | 1 | 1 (the replay has no next step) | convoluted |

## Blockers checked in the code (not only a design problem)

1. **`timp up` will not start without a buyer private key.** `protocol/timp/cli.py:74-83` raises an error unless `--private-key-file` or `TIMP_BUYER_PRIVATE_KEY` is set. The user also needs test USDC. No screen says how to get either. **Confirmed.**
2. **The install command does not work for a website visitor.** `pip install -e ./protocol` only works inside a cloned copy of the repository. No published package exists yet (TBD).
3. **The browser probably cannot reach the local proxy.** No module in `protocol/timp/` sets CORS headers (grep for `access-control` and `cors` found only a `--no-cors` flag in `devnet.py`). Without those headers, a page on freepi.ai cannot read responses from `127.0.0.1:8787`, so the connected playground in the spec cannot work as written. **Confirmed in code; not yet tested in a browser.**

## Redundancy map (from redundancy.md)

- **Duplicate paths (5):** the `timp up` command appears 3 times, in 3 different versions, plus a hero button. The hardware measurements appear in 5 places. The signature check appears twice. "Run a provider" has 2 entry points. A real job can be seen on 3 surfaces.
- **Duplicate information (8):** "Testnet" appears up to 5 times on the Overview alone. The signer address appears 6 or more times. MRTD appears 3 times. Gas per job appears 3 times in 2 formats. The receipt shows the same values as rows and again as JSON.
- **Overlapping features (4):** Overview overlaps with Providers. "How it works" overlaps with the recorded run. The live playground overlaps with the recorded run. The stats strip, the settlements table and "How it works" all describe settlement costs.
- **One concept, several names:** for the trust result, "attested", "checked", "verified", "proof checked" and "signature valid". For the hardware, "enclave", "sealed hardware" and "TEE".
- **Wrong claim:** the hero chip says "Proof checked", but the browser cannot check the hardware proof (spec §6.2). Only the `timp` client can.

## Density

| Screen | Elements (approx.) | Target | Verdict |
|---|---|---|---|
| Overview | ~45, ~23 unexplained terms | ~20, ≤3 terms (the Web Search page uses ~3) | Overloaded |
| Providers | ~40 | Fold into one line on the overview | Overloaded |
| Playground, connected | ~22 | One cost line under each answer | Overloaded |
| Playground, no proxy | ~12 | | Acceptable, but repeats the setup steps |
| Recorded run | ~10 | | Clean, but 6 steps is too many |
| Homepage row | 1 row | | Clean |
| Run a provider | | | Wrong audience for freepi.ai; move to GitHub |

## Simplification proposals (ranked)

### 1. Make it one page, with no tabs (L)
- **Now:** a 4-tab subnav across 7 screens. The spec (§4) prescribes this structure, which is the root cause.
- **Proposed:** one FreePi-style page: hero, how it works, a real job, features, setup, FAQ, other products. Run a provider moves to the GitHub docs, and "Can I run a provider?" becomes an FAQ entry linking there.
- **Saves:** 3 tabs and 4 screens; improves all 3 journeys. Revise spec §4 first, or the 4-tab structure will come back when someone builds from the spec.

### 2. Lead with "Watch a real run" (S)
- **Now:** the primary button "Try the playground" leads every first-time visitor to "No local proxy found".
- **Proposed:** make the primary button "Watch a real run", which plays the recorded job inline, with no install. Make the secondary button "Use it from your code".
- **Saves:** 2–3 steps in J1 and J3, and removes their main dead end.

### 3. Remove the jargon from everything above "Technical details" (M)
- **Now:** about 23 unexplained terms on the Overview, including MRTD, RTMR3, SPKI, EIP-712, keeper, gas, settle, attested and micro-USDC.
- **Proposed:** plain copy, for example "Check, Chat, Pay later". All hashes, the signer, the signature check and gas figures go into one collapsed "Technical details" section. The full table of replacement copy is in J1-understand.md.

### 4. Cut the stats strip and the settlements table from the main view (S)
- **Now:** "~$0.0012 Cost to settle a job" is the biggest number on the page, and readers take it for the price of a prompt.
- **Proposed:** show the price people actually pay ($0.50 per 1M tokens in, $1.50 per 1M tokens out) in the features section. The single real job (proposal 5) replaces the table as the proof.

### 5. Cut the recorded run to 3 steps shown together (S)
- **Proposed:** "Checked the hardware", "Asked and answered privately", "Paid", with a BaseScan link, and end with the install command.

### 6. Show one line per answer instead of a receipt panel (S)
- **Proposed:** under each answer, "Cost $0.0002 · Hardware checked ✓ · Details". Job, channel, signature and JSON go behind Details.

### 7. Remove the Providers directory while there is one provider (S)
- **Proposed:** one "Running on" line on the overview, with its hashes under Technical details. Bring back search and filters when there are enough providers to need them.

### 8. Give one setup path, the same everywhere (M; depends on blockers 1–2)
- **Proposed:** one install-and-run command. The first run of `timp up` creates a local test wallet and prints a link for getting test USDC. Drop the MCP tab until its arguments are known.

## Decisions for the owner (not settled by the critique)

- Whether to keep the live in-browser playground at all. It needs CORS support in the proxy and a wallet flow. The alternative is the recorded run plus "use it from your code".
- The homepage-row copy: keep "Pay per token in USDC", or present it as a free testnet preview.

## Already good

- The headline "Private AI you can check." and the homepage product row.
- The recorded-run concept: it is the best no-install proof the page has.
- The empty states and the failed-signature state are clear. Keep them for later, when they are needed.

Details: `journeys/J1-understand.md`, `journeys/J2-J3-try-it.md`, `redundancy.md`.

## Owner decision, 2026-12-11: the live chat playground moves to Bots

The owner wants a live chat playground, but in Bots (bots.freepi.ai), not on the Private Inference product page. Consequences:

- The product page drops the playground screens (v1 screens 4a and 4b). Its main button becomes "Chat with it in Bots". The secondary button is "Watch a real run".
- The CORS and in-browser wallet blockers no longer apply to the product page. Inside Bots, the Bots server would call the sealed hardware, so it would need to hold the TIMP buyer key and pay the provider.
- Bots' existing payment wallet is a Stripe Link card, not USDC (`packages/adapters/src/providers/payment-wallet/link/`). That makes a USDC wallet for each user unnecessary in Bots.
- Privacy wording changes. When Bots makes the call, Freepi's server sees the prompt, as it does for any Bots chat, and only the hardware host is shut out. The page needs an honest answer to "Who can see my prompts?" (open question).

The simplified one-page mockup is `../v2.html`, with screenshots in `../shots/v2.png`, `../shots/v2-390.png` and `../shots/v2-hero.png`.

### Update, same day: Bots entry point turned off for now

The owner wants Bots to have a model selector before the product page sends anyone there. In v2 the main button is now "Watch a real run" and the second is "Use it from your code". The fine print says "Chat in Bots is coming soon". Because the page no longer routes through Bots, the "Who can see my prompts?" answer is back to "only you and the sealed hardware".
