# J2 and J3: trying Private Inference

Critique of the static mockup `docs/artifacts/2026-12-11-freepi-private-inference/index.html` (screens `#overview`, `#providers`, `#pg-off`, `#pg-on`, `#pg-proof`), judged against the screenshots in `shots/`. Values tagged SAMPLE or TBD are placeholders and are not counted as defects. The question is "how could this be simpler and clearer", not "does it work".

Tone reference: the live Free Web Search page (`ref/search.png`). It puts one copyable line in the hero ("Paste into your agent"), a three-step "How it works" in plain words, and manual setup lower down. That page is the model the critique below points toward.

---

## J2: "Get it running and send my first private prompt"

Persona: a developer who is convinced enough to try. Not a crypto or confidential-computing expert.
Ideal path (4 steps): product page, copy one install-and-run command, playground detects the proxy, send a prompt and see the answer and its cost.

### Friction scorecard

| | Ideal | Mockup |
|---|---|---|
| Screens visited | 2 (overview, playground) | 2 to 3 (overview, then playground setup card or Providers CLI tab, then connected playground) |
| Steps | 4 | 7 or more, and the journey cannot finish as written (see dead ends) |
| Decisions | 0 | 4 (which CTA, which snippet tab, which provider, which model) |
| Re-entry | none | the user must pick between three copies of the `timp up` command that differ |
| Dead ends | none | 2 hard blockers: install command needs a cloned repo; no wallet or test USDC step |

Actual walk:

1. Overview hero: two CTAs, "Try the playground" (primary) and "Run `timp up`" (ghost) (`overview.png`, hero). Decision 1: which one. The words "Run `timp up`" mean nothing yet to a first-time visitor.
2. If they pick "Run `timp up`", they jump to the Quickstart at the bottom of the page, which says "One command" and shows only `timp up …` with no install step (`overview.png`, Quickstart). The command fails because `timp` is not installed.
3. If they pick "Try the playground", they land on `#pg-off`, which says "Two commands" and adds `pip install -e ./protocol` (`pg-off.png`, step 1). Overview said one command; the playground says two. The user notices the mismatch.
4. **Dead end A.** `pip install -e ./protocol` is an editable install of a local folder. It only works from inside a clone of the repository. A visitor on freepi.ai has no `./protocol` folder. No clone step is shown.
5. **Dead end B.** `timp up` requires a buyer private key (`--private-key-file` or `TIMP_BUYER_PRIVATE_KEY`; `protocol/timp/cli.py` lines 74-82) and, to pay, a wallet holding test USDC on Base Sepolia. No screen mentions creating a key, getting test USDC, or a faucet. The `#pg-off` lede even says "your wallet key never touches this page", which is the first time a wallet is mentioned and implies the user already has one.
6. "Retry connection" (primary on `#pg-off`). Fine, but the page claims it "connects on its own", so a Retry button is a second mechanism for the same thing.
7. Connected playground (`pg-on.png`): model `<select>` with exactly one option. Decision 4 with no real choice.
8. Send. Read the answer. Find the cost: it is in a right-hand "Receipt" panel as "0.000214 USDC (214 micro-USDC)", above Job, Channel, Witness sig, Settles and an open Receipt JSON block.

The Providers screen is an optional detour in this journey, but the overview Quickstart links to it ("See providers →"), and there the user meets decision 2 (CLI proxy / Python / MCP tabs) and decision 3 (a provider card, when there is only one provider).

Possible technical blocker, not verified: `grep` finds no `Access-Control-Allow-Origin` handling in `protocol/timp/cli.py`. A page on freepi.ai calling `http://127.0.0.1:8787` from the browser needs CORS (and Chrome's Private Network Access preflight). If the proxy does not send these headers, the "page connects on its own" promise fails. Someone should check this before the design is built.

Hesitations:
- "Chat with a checked enclave." (`#pg-off`, `#pg-on` headline). "Enclave" is unexplained.
- "Looked for http://127.0.0.1:8787/healthz" plus "Change address" (`pg-off.png`, status row). Useful for debugging, noise for a first visit.
- "Streaming · max 256 tokens" under the composer (`pg-on.png`). Neither setting is adjustable, so it is information with no use.

### Take-away pass

**Overview (`overview.png`)**
- Remove the "Run `timp up`" ghost CTA or rename it. Replace both CTAs with the single install line itself in the hero, as the Free Web Search page does.
- Collapse the four-stat strip (Attested providers, Intel TDX status, Cost to settle a job, Jobs settled) into one quiet line, or move it below How it works. None of these numbers help someone install. "Cost to settle a job ~$0.0012" is a protocol cost, not what the user pays for a prompt, and readers will confuse the two.
- Move "Recent settlements / Every batch is on Base." (transaction table with Block, Gas used, Gas per job) off the main page, or into a "Proof" section further down. It is evidence for evaluators, not a step for J2.
- Move the "Hardware measurements the client pins" disclosure (MRTD, RTMR3, TLS key) to Providers or docs.
- Hero badge "Proof checked · MRTD 2a6743…ec2b70" on the illustration: drop the hash; keep "Proof checked" only if it is live.
- Quickstart: keep, but it must match the playground setup exactly (same install step).

**Providers (`providers.png`)** — with one provider, this whole tab is not needed for J2.
- Signature banner, filter row (search, All / GPU (H100) / CPU TDX), "1 provider" count, six-row identity table (MRTD, RTMR3, Enclave meter, TLS key, DeliveryChannel, Reachable), three snippet tabs, a demo empty state ("No GPU (H100) providers yet"), and a demo failure banner ("If the signature fails"). That is eight blocks to present one provider.
- The empty state and the failure banner are state illustrations for the mockup reviewer. They should not appear on the same screen as the happy path; show them as separate mockup states.
- The search box and hardware filter have nothing to filter. Remove until there are several providers.
- The identity table belongs behind one disclosure: "Technical details".
- The CLI proxy snippet duplicates the overview Quickstart and the `#pg-off` step 2, and here it overflows the code box and collides with the COPY button (`providers.png`, code block).
- MCP tab shows a config with a "placeholder (TBD)" note. Showing a tab whose content is not real yet adds a decision and a doubt. Hide it until it is real.

**Playground, no proxy (`pg-off.png`)**
- Ghost illustration panel: decorative, takes the left 200 px of the setup card. Optional.
- "Looked for …/healthz" and "Change address": collapse into a small "Using a different port?" link under the commands.
- Two buttons are fine (Retry, See a recorded run), but if the page auto-detects, rename "Retry connection" to "Check again" and make "See a recorded run" more visible, since most visitors will not install.

**Playground, connected (`pg-on.png`)**
- Model `<select>` with one option: show the model as plain text ("DeepSeek V4.1 Flash").
- "Streaming · max 256 tokens": remove.
- Receipt panel: six rows plus open JSON plus a fine-print footnote. For J2 the user needs one fact: what this cost. Shrink to one line under the answer; put the rest behind "Details".
- "Signed by enclave" pill and "Local proxy connected" pill: two status pills with different jargon. Keep one.
- The headline "Chat with a checked enclave." is repeated from `#pg-off`; on the connected screen the headline can go entirely so the chat starts higher.

### Jargon (J2 screens)

| Term (where) | Problem | Replacement |
|---|---|---|
| "enclave" (`#pg-off`, `#pg-on` headline, composer placeholder) | Unknown to most developers | "sealed server" or "private server". Headline: "Try it privately." |
| "proxy" / "local proxy" (`#pg-off`, `#pg-on`) | Acceptable to developers, but say what it does | "the `timp` app on your computer" once, then "timp" |
| "`timp up`" as a button label (overview hero) | A command name is not an action | "Install" or show the command itself |
| "Attested" (provider pill) | Crypto/TEE term | "Hardware checked" |
| "MRTD", "RTMR3", "SPKI SHA-256", "TLS key" (overview stat, disclosure, Providers table) | Expert-only | Hide behind "Technical details" |
| "Enclave meter", "DeliveryChannel" (Providers table) | Contract internals | Hide behind "Technical details" |
| "registry", "manifest v1", "signed by 0x5811…", "pinned signer" (Providers banner, Quickstart copy) | Expert-only | "The provider list is signed by Freepi and checked in your browser." Address in details. |
| "Job", "Channel", "Witness sig" (Receipt) | Protocol identifiers | Hide behind "Details" |
| "micro-USDC" (Receipt) | Unit nobody uses | Show dollars: "$0.0002 (test money)" |
| "keeper batch" ("Settles: In the next keeper batch") | Unknown role | "Paid on Base within a few minutes" (TBD: real timing) |
| "Reasoning · 41 tokens" (answer) | Fine for developers | Keep |
| "Streaming · max 256 tokens" | Noise | Remove |
| "healthz" (`#pg-off` status row) | Endpoint name | Remove from default view |
| "Base Sepolia", "test USDC" (eyebrow, fine print) | Needed, but explain once | "Testnet: you pay with free test money (test USDC on Base Sepolia)." |

### The simpler version (J2)

1. **Overview hero** shows one copy box and one sentence:
   - Label: "Run this on your computer"
   - Code: one command that installs and starts (TBD: needs a published package or install script, for example `pipx run timp-protocol up` or `curl -fsSL https://freepi.ai/timp/install.sh | sh`; today only `pip install -e ./protocol` from a clone exists).
   - Under it: "It checks the hardware, then serves an OpenAI-compatible API on 127.0.0.1:8787. Free test money only."
   - One link: "No install? Watch a real run →" (goes straight to the recorded run, see J3).
2. **First run of `timp up` handles the wallet.** If there is no key, it creates one locally and prints a faucet link for test USDC (TBD: product decision and CLI work; today it exits with "--private-key-file or TIMP_BUYER_PRIVATE_KEY environment variable is required"). The web page states this in one line: "The first run makes a test wallet on your computer and shows where to get free test USDC."
3. **Playground** detects `timp` automatically. While waiting, it shows the same single command (identical text to the hero) and "Waiting for timp on this computer…". No Retry button needed if polling works; keep "Check again" as a small link.
4. **Send a prompt.** Under each answer, one line: "Cost $0.0002 · Hardware checked ✓ · Details". Details expands the job, channel, signature and JSON.

Concrete changes:
- Make the install command identical everywhere it appears (overview Quickstart, `#pg-off`, Providers CLI tab). Today there are three versions: one without install, one with `pip install -e ./protocol`, and one with the full unshortened URL.
- Fold Providers into Overview as a single "Running on" row ("1 provider: Phala Cloud, Intel TDX, DeepSeek V4.1 Flash, $0.50 in / $1.50 out per 1M tokens. Technical details ▸") until there are at least two providers. Remove the Providers tab for now.
- Replace the CLI / Python / MCP tabs with the CLI command plus one line: "Already using the OpenAI SDK? Point `base_url` at `http://127.0.0.1:8787/v1`." Python and MCP go to docs.
- Drop the model `<select>` while there is one model.

---

## J3: "Try it without installing anything"

Persona: a visitor who will not install anything.
Ideal path (2 steps): product page, see a real run, understand that it happened privately and was paid for.

### Friction scorecard

| | Ideal | Mockup |
|---|---|---|
| Screens | 1 to 2 | 3 (overview, playground setup card, recorded run) |
| Steps | 2 | 3 to get to the replay, then 6 more clicks through the stepper |
| Decisions | 0 | 2 (which hero CTA; "Retry connection" vs "See a recorded run instead") |
| Dead ends | none | the replay's step 6 has no next action shown; the key value ("Charge") is TBD in step 4 |

Actual walk:

1. Overview hero: there is no "see a real run" link. The closest is "Try the playground" (`overview.png`).
2. `#pg-off`: the visitor is told to install two commands. The no-install option is the secondary button "See a recorded run instead" (`pg-off.png`). The visitor's goal is the secondary path on a screen built for the other persona.
3. `#pg-proof`: a six-step stepper, landing (in the mockup) on step 4 "Final receipt" (`pg-proof.png`). The visitor has to click "Next" five times to see the whole thing.

What the visitor actually wants to see: the question, the answer, proof it ran on checked hardware, what it cost, and a link to the payment on chain. In the stepper these are split over six panels. The step 4 panel shows "Signed by (meter)", "Charge: TBD", "Signature: TBD". The prompt and answer are not visible at step 4 at all; the visitor has to remember them from steps 1 and 3.

Credit: the stepper's left column subtitles ("You type a question", "Enclave signs what you owe") are already plain. The step 4 body copy ("Nothing has touched the chain yet.") is clear. The idea of a recorded real run is the right answer for this persona.

### Take-away pass

**Recorded run (`pg-proof.png`)**
- Six steps is too many. "Signed voucher" (step 2) and "Final receipt" (step 4) are both about paying; "Recover from logs" (step 6) is a failure-recovery feature, not part of a normal run.
- Step subtitles "EIP-712, off-chain", "settleMany, 8 jobs", "X25519 decryption" are the expert layer; they replace the plain subtitle rather than adding to it.
- Prev/next buttons ("← Streamed answer", "Settled on Base →") plus clickable stepper rows: two ways to move. For three steps, show all three at once and drop navigation.
- "Step 4 of 6" label duplicates the stepper highlight.

**Overview (`overview.png`)** for J3
- The stats strip and settlement table are partly serving J3 (evidence that it is real). But a gas table is weaker evidence for a non-expert than one complete worked example. Replace the table with the recorded run inline, and link the table from it.

### Jargon (J3 screens)

| Term (where) | Replacement |
|---|---|
| "Signed voucher", "EIP-712, off-chain" (step 2) | "Your computer signs a small IOU for this prompt. Nothing goes on chain yet." |
| "Final receipt", "FinalReceipt", "meter" (step 4) | "The sealed server signs the final bill: $0.0002." Meter address in details. |
| "settleMany, 8 jobs" (step 5) | "Paid on Base together with 7 other prompts, in one transaction. View on BaseScan ↗" |
| "Recover from logs", "X25519 decryption" (step 6) | Remove from the main replay. If kept: a footnote, "If your connection drops, you can still get the answer back from the chain." |
| "job" (headline "Follow one real job.") | "Watch one real prompt." |
| "Base Sepolia" (lede) | "a test network" with "Base Sepolia" in fine print |

### The simpler version (J3)

1. **Overview hero** secondary link: "No install? Watch a real run →". It scrolls to (or opens) the replay directly, skipping the setup card.
2. **The replay is one panel, three steps, all visible at once:**

   > **1. Checked the hardware.** Before sending anything, the app confirmed the server is sealed Intel hardware running the expected code. ✓
   >
   > **2. Asked and answered privately.** "Explain Intel TDX in 2 sentences." → the answer, shown in full. The server operator cannot read either.
   >
   > **3. Paid.** Cost $0.0002 in test USDC. The server signed the bill; it was paid on Base with 7 other prompts. View on BaseScan ↗
   >
   > Technical details ▸ (voucher signature, FinalReceipt, MRTD, recovery from logs)

   Ending: "Want to try your own prompt? Run this on your computer:" plus the same single command from the hero. This removes the dead end after the last step.
3. On `#pg-off`, keep "See a recorded run" but make it equal weight to the install path, since the page cannot know which persona arrived.

Note: step 2's claim "the server operator cannot read either" must be checked against the actual threat model before use (TBD). Charge, signature and the real prompt/answer for the replay are TBD from a recorded run.

---

## Clarity issues (both journeys)

1. **"One command" vs "Two commands".** Overview Quickstart heading says "One command, then use any OpenAI client." `#pg-off` says "Two commands." The Providers CLI tab shows the long one only. Pick one install story and use the same text in every place.
2. **The install command cannot work for a visitor.** `pip install -e ./protocol` assumes a cloned repo. This is the largest blocker in J2.
3. **No wallet or test-money step anywhere.** `timp up` requires a buyer private key (`protocol/timp/cli.py` lines 74-82) and a funded wallet. The page never says how to get either.
4. **Two different costs on one product.** "Cost to settle a job ~$0.0012" (overview stat) and "0.000214 USDC" per prompt (receipt). A reader will assume the first is the price. Rename the stat to "Network fee per prompt (paid by the provider's keeper)" or move it to details. TBD who pays the gas.
5. **The headline promise is never shown in the product.** "Private AI you can check." The check happens in the CLI; the playground shows "Local proxy connected" and "Signed by enclave", neither of which says "hardware checked". Add one plain "Hardware checked ✓" status where the user chats.
6. **The primary CTA for J3 leads to a setup screen.** "Try the playground" sends non-installers to an install card.
7. **Mockup states mixed into the design.** On Providers, the empty state and the "If the signature fails" banner sit below the real card. Readers of the mockup see the density of three states at once; split them into separate mockup screens so the real page can be judged.
8. **Possible CORS blocker (unverified).** No CORS handling found in `protocol/timp/cli.py`; the browser playground on freepi.ai may not be able to reach `127.0.0.1:8787`. Check before building `#pg-on`.

## Verdicts

- **J2: convoluted.** 7+ steps against an ideal of 4, four decisions where none are needed, three differing copies of the command, and two hard dead ends (repo-only install, no wallet step).
- **J3: convoluted.** The no-install path is a secondary button on a setup screen, the replay takes six clicks across six panels, and the prompt, answer and cost are never on screen together.

## What is already good

- The Testnet note "nothing here costs real money" is in the hero (`overview.png`). Keep it.
- `#pg-off` tells the user what will happen next ("The page connects on its own once the proxy is running") and offers a no-install alternative. The structure is right; only the content and weighting need work.
- Hashes are truncated with copy buttons and BaseScan links, as the spec asks.
- The receipt panel exists at all; cost per prompt is visible on the same screen as the chat.
- The stepper's plain subtitles in `#pg-proof` ("You type a question", "Enclave signs what you owe") are already in FreePi's voice.
