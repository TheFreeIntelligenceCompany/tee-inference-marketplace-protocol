# Private Inference mockup: redundancy and information architecture

Critic: redundancy / IA. Inputs: `index.html`, screenshots in `shots/`, the
FreePi Web Search reference page (`ref/search.png`), and
`protocol/FRONTEND_SPEC.md`.

The owner's complaint holds up. The mockup takes one product that would fit
on one FreePi product page and spreads it over 4 tabs and 7 screens. It tells
the same "check the hardware, pay with a voucher, settle in batches" story
three times. It repeats the `timp up` command three times and names one
concept five different ways. It also puts operator (supply-side) material on
a consumer page. Most of this comes from the spec: `FRONTEND_SPEC.md` §4
prescribes "4 Views / Tabs", and the mockup follows it faithfully. The fix
is to change the IA, not to polish each screen.

What is already clean: the homepage row (`home.png`) is a good fit. It is one
row with one plain sentence and a grey "Testnet" pill, which matches the
existing list. The "liveness only" note on the provider card appears once and
is required by spec §6.2. The recorded-run stepper (`pg-proof.png`) is the
clearest screen in the set: it shows one idea per step and has one primary
button.

---

## Duplicate Paths (5)

| # | Goal | Routes in the mockup | Canonical | Remove |
|---|------|----------------------|-----------|--------|
| P1 | Get the `timp up` command | (a) Overview hero button "Run `timp up`" (`overview.png`, hero); (b) Overview Quickstart code block (`overview.png`, bottom); (c) Providers card "CLI proxy" tab (`providers.png`); (d) Playground no-proxy step 2 (`pg-off.png`) | One Setup section on the single page | (c) and (d). The playground and the provider card link to Setup. The hero button becomes the Setup anchor or the copy block itself, as on the Web Search page. |
| P2 | See hardware measurements (MRTD etc.) | (a) Hero illustration chip "Proof checked · MRTD 2a6743…" (`overview.png`); (b) stats tile link "See measurements" (`overview.png`); (c) "+ Hardware measurements the client pins" drawer (`overview.png`, holds MRTD, RTMR3, TLS key); (d) provider card rows MRTD/RTMR3/TLS/meter/channel (`providers.png`); (e) How it works step 01 names MRTD and RTMR3 in prose | The provider's "Technical details" disclosure | (a) chip, (b) link, (c) drawer. Rewrite (e) in plain words. |
| P3 | Check the registry signature | (a) stats tile "Signature valid · Registry checked in your browser" (`overview.png`); (b) Providers green banner "Signature valid… + How this is checked" (`providers.png`) | One line above the provider row, with "How this is checked" folded inside Technical details | (a) |
| P4 | Reach "Run a provider" | (a) subnav tab (all screens); (b) "Run one →" link in the GPU empty state (`providers.png`) | One FAQ answer: "Can I run a provider?" linking to the GitHub operator guide | The tab, the empty-state link, and the whole `ops.png` screen |
| P5 | See a real job end to end | (a) Overview "Recent settlements" table, 1 row (`overview.png`); (b) Recorded run, 6 steps, step 5 "Settled on Base" (`pg-proof.png`); (c) Playground connected receipt panel (`pg-on.png`) | The recorded run, shortened and placed on the main page | (a) as a separate section. Its tx link goes into the recorded run's "Settled" step. |

## Duplicate Information (8)

| # | Fact | Where it appears | Keep it in |
|---|------|------------------|------------|
| I1 | Testnet / test USDC / Base Sepolia | Homepage pill; hero eyebrow "TESTNET · BASE SEPOLIA"; note under the CTAs "Testnet only… nothing here costs real money"; stats "test USDC"; provider subline "Base Sepolia"; footer on every screen "Testnet only: Base Sepolia, test USDC" (`overview.png`, `providers.png`, `pg-*.png`, `ops.png`). Up to 5 times on the Overview alone. | The eyebrow plus one FAQ answer. Drop the footer sentence and the under-CTA note, or keep exactly one of them. |
| I2 | Registry signer `0x5811Ee…0586a7` | Overview quickstart; Providers banner; Providers CLI block; Playground step 2; Providers failure state (`0x5811…86a7`); "How this is checked" (as both Recovered and Pinned) | Inside the `timp up` command in Setup, plus Technical details |
| I3 | MRTD `2a6743…ec2b70` | Hero chip, Overview drawer, provider card | Technical details only |
| I4 | Gas per job | Stats tile "~$0.0012 / 78,776 gas per job"; How it works "about 78.8k gas each"; settlements table "78,776", all on one screen (`overview.png`) and in two formats | One plain sentence: "Settling costs about a tenth of a cent per job." The raw gas figure goes in Technical details or docs. |
| I5 | "Checked" claims | Hero "Private AI you can check" plus "Proof checked" chip; stats "Registry checked"; Providers h1 "Every provider, checked."; Playground h1 "Chat with a checked enclave."; Overview note "verified anchor transactions" | The hero headline only. Note: the hero chip "Proof checked" makes a claim a static web page cannot back up, because spec §6.2 says the browser cannot check the hardware; only the `timp` client can. |
| I6 | Signature status | Stats "Signature valid"; Providers banner "Signature valid."; provider "Attested" badge; receipt "Signed by enclave" | One status line on the provider row |
| I7 | Proxy runs locally / keys stay local | Hero lede; Quickstart "Your keys stay on your machine"; Playground lede "wallet key never touches this page"; Playground input placeholder "It runs inside the enclave" | One features row: "Your keys stay on your machine." |
| I8 | Receipt values | Receipt rows Job / Channel / Witness sig, then the same values again in the "Receipt JSON" block directly below (`pg-on.png`) | One line, "Charged 0.000214 USDC · signed by the enclave", with the JSON under a disclosure |

## Overlapping Features (4)

1. **Overview vs Providers.** Both screens show signature status, measurements and
   the `timp up` command (`overview.png` stats, drawer and Quickstart;
   `providers.png` banner, card and CLI tab). With one provider, the
   Providers tab is one card plus demo states. **Merge** it into one
   "Provider" section on the main page.
2. **How it works (3 steps) vs Recorded run (6 steps).** They tell the same
   story: check the hardware, then the voucher and answer, then batch settlement,
   then log recovery (`overview.png` steps 01–03; `pg-proof.png` steps 1–6).
   **Merge**: keep How it works as 3 plain steps, and add "See one real job"
   that expands into the recorded steps with real tx links.
3. **Playground connected vs Recorded run.** Both show a prompt, a streamed answer and a
   receipt (`pg-on.png` vs `pg-proof.png` steps 1–4). The live version
   requires installing a Python package (`pg-off.png` step 1:
   `pip install -e ./protocol`, a repo-relative path a visitor cannot run).
   A visitor who has already run `timp up` has an OpenAI-compatible endpoint
   and can use any client. **v1: cut the live playground**, and keep the
   recorded run as the no-install path. If it returns later, make it one
   chat box without the receipt grid.
4. **Stats strip vs settlements table vs How it works.** All three report settlement
   economics (`overview.png`). **Cut** the strip and the table, and keep one sentence.

## Hierarchy & IA (6)

1. **Tabs vs one page.** Every other FreePi product is one quiet page:
   hero, how it works, features, setup, FAQ, other products (`ref/search.png`).
   This one has a second navigation bar under the global nav, and the tab
   bar sits between the hero and the content on every screen (`overview.png`,
   `providers.png`, and the others). On mobile the last tab is cut off
   ("Run a provide", `overview-390.png`). **Recommendation: one page**, with
   the same section order as Web Search.
2. **Supply-side content on a consumer page.** `ops.png` covers CPU provider,
   GPU provider and Keeper. Its commands are marked "illustrative; TBD from
   the operator guide", and one tag reads "TBD: required env vars". A keeper
   is infrastructure that no buyer needs to know about. **Move** all of it to
   the GitHub README or operator guide, and link it from one FAQ answer.
3. **Stats strip earns nothing for a visitor.** "Attested providers: 1",
   "Intel TDX status: Up to date / 0 advisories", "Cost to settle a job" and
   "Jobs settled 96 (SAMPLE)" (`overview.png`). A count of 1 reads as
   weakness, and "Up to date / 0 advisories" needs knowledge of TDX TCB
   levels to mean anything. **Cut.**
4. **One-provider directory UI is overkill.** A search box, All/GPU (H100)/CPU
   TDX filters and a "1 provider" count sit above a single card. A
   permanent "No GPU (H100) providers yet" empty state is shown as "what the
   GPU filter shows today" (`providers.png`). With one provider, the filter
   only ever leads to an empty state. **Cut** the search, filters and empty
   state until there are about 5 or more providers.
5. **One concept, one name.** Several concepts have more than one name:
   - Trust result: *attested* (stats label, card badge), *checked* (4 headings),
     *verified* (settlements note), *proof checked* (hero chip), *signature valid*
     (stats, banner), *signed by enclave* (receipt).
   - Hardware: *sealed hardware* (homepage, hero), *Intel TDX* (hero, stats),
     *enclave* (playground, recorded run), *TEE* (code sample "verified TEE"),
     *sealed model server* (`ops.png`).

   Pick "checked" for the user-facing result, because it matches the
   headline, and "secure hardware (Intel TDX)" for the machine on first use,
   then "enclave". Keep "attested" and "EIP-191" inside Technical details.
6. **Jargon above the fold.** The Overview uses about 23 unexplained terms:
   Intel TDX, USDC, Base Sepolia, MRTD, RTMR3, attested, registry,
   advisories, gas, keeper, batches, EIP-712, voucher, TLS key, Base logs,
   BaseScan, block, `recent_settlements`, keeper URL, anchor transactions,
   `127.0.0.1:8787`, registry-signer, OpenAI-compatible. The Web Search
   reference uses about 3 (MCP, HTTP, `web_search`). The How it works step
   bodies (`overview.png`) read like protocol documentation. Rewrite them, for
   example: "Your computer checks the server's hardware before sending
   anything. If it doesn't match, it won't connect."

Mobile defect seen while checking: in `overview-390.png` the "Recent
settlements" section shows its heading and caption followed by about 300 px of
empty space; the table row does not appear. This matters only if the section
survives, and the proposal below cuts it.

## Density (7 screens)

Counts are distinct visible content elements and data points, excluding
global nav and footer. They are hand counts from the screenshots and
accurate to about ±10%.

| Screen | Elements | Technical values / jargon | Verdict | Target |
|--------|----------|---------------------------|---------|--------|
| Overview (`overview.png`) | ~45 (hero 7, tabs 4, stats 4 tiles × ~4, drawer, 3 steps, table 6 cols + note, quickstart 5) | ~23 terms, 6 hex/number values | Overloaded | ~20 elements, ≤3 hex values (all inside the command) |
| Providers (`providers.png`) | ~40 (banner 4, search + 3 filters + count, card: name, badge, subline, 2 tags, 2 prices, 6 detail rows with 2 BaseScan links, 3 tabs, code, note, empty state, failure state) | 7 hex values | Overloaded | Becomes one row: name, model, price, status, plus a Technical details disclosure |
| Playground, no proxy (`pg-off.png`) | ~12 | 2 commands, one not runnable by visitors | Acceptable, but redundant with Setup | Cut; Setup covers it |
| Playground, connected (`pg-on.png`) | ~22 (chat 7, receipt 5 rows with 4 SAMPLE values, JSON block, caption) | 4 hex values, shown twice | Overloaded on the right panel | Cut for v1 |
| Recorded run (`pg-proof.png`) | ~16 | 1 hex value per step | Clean | Keep, embedded; shorten to 4 steps (prompt, answer, receipt, settled), and fold "Recover from logs" into an FAQ answer |
| Run a provider (`ops.png`) | ~20 (3 blocks × name, body, 2 links, tag, code) | 3 TBD markers | Wrong audience | Move to GitHub |
| Homepage row (`home.png`) | 5 | 0 | Clean | Keep |

The Web Search reference has 6 sections with about 4 elements each, and its
only technical values are one URL and three setup commands.

## Proposed Simplified IA

**v1 has one page**, `/products/private-inference`, plus the existing
homepage row. It has no subnav and no other screens.

1. **Hero.** Eyebrow "Testnet". H1 "Private AI you can check." A one-sentence
   lede in plain words. The copyable `timp up` command block, which is the
   primary action, as on Web Search. One line: "Test USDC only. Nothing here
   costs real money." The illustration has no MRTD chip.
2. **How it works.** Three plain steps: your computer checks the hardware; you
   chat at normal speed and pay per token; payments settle later in batches.
   No MRTD, EIP-712 or gas in the visible text.
3. **See one real job.** The recorded run, shortened to 4 steps, with the real
   BaseScan transaction link in the "Settled" step. It replaces the stats strip
   and the settlements table.
4. **Features** (rows). Your keys stay on your machine · Works with any OpenAI
   client · Pay per token ($0.50 / $1.50 per 1M) · Open source (MIT).
5. **Setup.** Install, then `timp up`. Tabs: CLI | Python. The MCP tab is
   dropped while its arguments are TBD. Add a "Read the protocol docs" link.
6. **Provider.** One row: name, model, price, "Online (liveness only)".
   Under a **"Technical details"** disclosure: MRTD, RTMR3, TLS key, enclave
   meter, DeliveryChannel (with BaseScan links), registry signer, "How the
   signature is checked", the gas per job and the settlement contract. The
   signature-failure state replaces this row only when the check fails.
7. **FAQ.** Is this real money? · What does "check the hardware" mean? ·
   What if my connection drops? (log recovery) · Can I run a provider or
   keeper? (link to the GitHub operator guide).
8. **Other FreePi products.**

**Cut:** the 4-tab subnav, the stats strip, the settlements table, provider
search, filters and count, the GPU empty state, the live playground (both
states), the hero "Proof checked" chip, the Overview measurements drawer, the
repeated testnet footer line, and the duplicate receipt rows and JSON.

**Moved to GitHub docs:** the Run a provider page (CPU, GPU and Keeper), the
raw gas and economics figures beyond one sentence, and `recent_settlements`
/ keeper-URL behaviour.

**Spec impact:** `FRONTEND_SPEC.md` §4 ("4 Views / Tabs") should be revised
to match this IA before any build. Otherwise the 4-tab structure will come
back during implementation.
