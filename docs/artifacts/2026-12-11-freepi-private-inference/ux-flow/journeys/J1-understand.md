# J1: "What is this and should I trust it?"

Persona: a FreePi developer who sees a new homepage row and is curious. Not a crypto or confidential-computing expert.
Goal: understand in under a minute what Private Inference is, why it matters, and whether to try it.
Ideal path: homepage row, product page, the promise in one screen, one clear "try it" action (3 steps).

Evidence:
- `shots/home.png` (homepage row)
- `shots/overview.png` (desktop overview, full page)
- `shots/overview-390.png` (phone overview)
- `/private/tmp/claude-501/s/771128827592/scratchpad/shots/overview-fold.png` (desktop above the fold)
- `/private/tmp/claude-501/s/771128827592/scratchpad/ref/search.png` (live Free Web Search page, tone reference)
- `index.html` lines 273-274 (hero buttons), 290-300 (stat strip and measurements disclosure), 418-452 (Playground, no proxy screen)

**Verdict: convoluted.** The step count looks right, but the overview fails the take-away, hierarchy, progressive-disclosure and jargon checks at once, and the primary "try it" button leads to an install screen rather than to anything the visitor can try.

---

## Friction Scorecard

| Measure | Ideal | Actual | Evidence |
|---|---|---|---|
| Steps to "I understand the promise" | 2 (row, hero) | 2 if the visitor stops at the headline; more if they read the lede, which needs TDX explained | overview-fold.png, hero lede |
| Steps to "I tried it" | 3 | 6+: hero, "Try the playground", "No local proxy found" screen, clone repo (not stated), `pip install -e ./protocol`, `timp up ...` with a 40-character signer address, back to browser, "Retry connection". Wallet and test USDC are never mentioned (see Hesitations). | index.html 418-452 |
| Steps to a no-install look at it working | 3 | 4: hero, "Try the playground", setup screen, "See a recorded run instead" (secondary button at the bottom of a setup screen) | index.html 448 |
| Decisions on first screen | 1 | 3 equal-looking paths: "Try the playground", "Run `timp up`", plus the four-tab sub-nav (Overview / Providers / Playground / Run a provider) directly below | overview.png hero and tabs |
| Dead ends | 0 | 1 soft dead end: the primary CTA lands on "No local proxy found" for every first-time visitor | index.html 429 |

### Hesitations (where a first-timer stalls)

1. **Homepage row, "Pay per token in USDC."** (home.png, row 06). Every neighbouring row says "free". This row is the only one that asks for money, in a currency a non-crypto developer may not hold, and the row does not say it is test money. The "Testnet" pill does not explain that either.
2. **Hero eyebrow "TESTNET · BASE SEPOLIA"** (overview-fold.png). Two unexplained terms are the first words on the page.
3. **Hero lede "sealed Intel TDX hardware"** (overview-fold.png). "TDX" is unexplained. "Before a word leaves your machine, it checks the hardware's proof": "it" has no clear subject (the visitor has not yet been told there is a local program).
4. **Hero illustration badge "Proof checked MRTD 2a6743…ec2b70"** (overview-fold.png). A hash is the only text in the illustration. It reads as noise to the persona.
5. **Second button "Run `timp up`"** (overview-fold.png). The visitor has not been told what `timp` is. It looks like a command, but is a button that scrolls to a different command.
6. **Stat strip** (overview.png, y≈850-1000): "ATTESTED PROVIDERS 1", "INTEL TDX STATUS Up to date / 0 advisories", "COST TO SETTLE A JOB ~$0.0012 / 78,776 gas per job", "JOBS SETTLED 96 / $0.0065 test USDC in 12 batches". Every label needs crypto or TEE knowledge. "1 provider" reads as a weakness to a newcomer. "Cost to settle" is not the price the user pays for tokens, so the only dollar figure on the page answers a question the visitor did not ask.
7. **How it works** (overview.png, y≈1200-1370). "compares MRTD and RTMR3 to the pinned values, and pins its TLS key", "signed voucher (EIP-712)", "A keeper settles up to 16 jobs in one transaction, about 78.8k gas each", "recovered from Base logs". Three steps, roughly ten unexplained terms.
8. **Recent settlements table** (overview.png, y≈1530-1770). A block explorer table (transaction hash, block, gas used, gas per job) with one row, and a footnote mentioning `recent_settlements` and "keeper URL". On phone (overview-390.png, y≈1800-2080) the table does not render at all, leaving a large blank gap under "Every batch is on Base."
9. **Quickstart command** (overview.png, y≈1960-2040). Starts with `timp up` but never says how to install `timp`. The install step appears only on the Playground screen (index.html 445), and there it is `pip install -e ./protocol`, which assumes the visitor has already cloned the repository.
10. **Missing prerequisite.** Nothing on the overview says the visitor needs a wallet key or test USDC to pay for tokens. The only hint is on the Playground screen: "your wallet key never touches this page" (index.html 425). How a visitor gets a funded test wallet is TBD in both the mockup and FRONTEND_SPEC.md.

### What is already good

- **Headline "Private AI you can check."** (overview-fold.png). Short, plain, true to the product, and in FreePi's voice. Keep it.
- **Testnet reassurance line** "nothing here costs real money" (overview-fold.png, under the buttons). It answers the right worry. It just needs to come earlier and drop "Base Sepolia".
- **Layout and illustration** match the live FreePi product page (search.png): breadcrumb, eyebrow, big headline, wash panel with bots on the right. The ghost-bot row on the homepage fits the existing list.
- **"See a recorded run instead"** (index.html 448) is the best first-time experience in the whole mockup: no install, shows the real thing. It is just in the wrong place.
- **"One command, then use any OpenAI client."** (overview.png quickstart headline). Clear developer promise. Keep it.

---

## Take-away Pass

### Homepage row (home.png, row 06)

| Element | Remove? | Note |
|---|---|---|
| Ghost bot, name, arrow | Keep | Consistent with other rows. |
| "AI that runs inside sealed hardware your computer can check." | Keep, shorten | Good idea, slightly long. |
| "Pay per token in USDC." | Replace | Say it is test money, or drop payment from the row. |
| "Testnet" pill | Keep or replace with "Preview" | "Testnet" is a crypto word; "Preview" or "Beta" says the same to everyone. |

### Overview page

| Element | If removed, would the visitor still understand and act? | Action |
|---|---|---|
| Eyebrow "TESTNET · BASE SEPOLIA" | Yes | Replace with "PREVIEW" or "NEW · FREE TEST MONEY". |
| Headline | No | Keep. |
| Lede mentioning Intel TDX and USDC | Partly; needs rewriting | Rewrite in plain words (see below). |
| "Try the playground" (primary) | It currently fails the visitor | Point it at the recorded run, or rename it to match where it goes. |
| "Run `timp up`" (secondary) | Yes | Make it "Use it from your code" and scroll to the quickstart. |
| Testnet fine print | Keep, plainer | |
| "Proof checked MRTD 2a6743…" badge in illustration | Yes | Keep "Proof checked", drop the hash. |
| Four-tab sub-nav | Yes, for J1 | Keep the tabs, but they compete with the hero buttons. "Run a provider" is for a different audience (hardware operators); move it to the footer or the Providers page. |
| Stat strip (4 stats) | Yes | Remove from the overview. Move to Technical details or the Providers page. At most keep one plain line: "1 checked server online now." |
| "+ Hardware measurements the client pins" disclosure | Yes | Move to Technical details. |
| How it works (3 steps) | Partly; the idea helps, the wording does not | Keep 3 steps, rewrite in plain words. |
| Recent settlements table | Yes | Move to Technical details. Broken on phone anyway. |
| Quickstart command | No, for developers who want to try it | Keep, add the install step and what you need first. |
| "See providers" / "Read the protocol docs" links | Partly | Keep "Read the docs". |
| Footer line "open TIMP protocol (MIT). Testnet only: Base Sepolia, test USDC." | Yes | Keep "open source (MIT)"; the testnet fact is already stated. |

### One primary action?
No. Above the fold there are two hero buttons plus four tabs. Further down there is a copy-able command and two text links. The black "Try the playground" button is the loudest element, but it leads to an install screen, so the strongest visual cue sends visitors into the hardest path.

### Hierarchy vs. importance
The stat strip uses the largest type on the page after the headline (≈48 px numbers like "~$0.0012" and "96"), but these are the least important facts for this persona. The quickstart, the thing a developer acts on, is at the bottom.

### Stated more than once
- "Testnet" / "Base Sepolia" / "test USDC": eyebrow, fine print under buttons, stat strip ("test USDC"), settlements headline ("on Base"), footer. Five times.
- "78,776 gas per job" (stat strip) and "about 78.8k gas each" (How it works) and "78,776" (settlements table). Three times, in three formats.
- The `timp up` command: hero button label, quickstart block, Playground setup screen.
- MRTD: illustration badge, stat strip link "See measurements", disclosure, How it works.

---

## Jargon Inventory

"Hide" means move to the Technical details section (see The Simpler Version). Replacement copy is exact.

| Term | Where | Action | Replacement / note |
|---|---|---|---|
| Intel TDX | hero lede, stat label, How it works | Replace on overview; keep in Technical details | "sealed hardware" or "a sealed server". In Technical details: "Intel TDX, a CPU feature that keeps a server's memory encrypted and locked, even from its owner." |
| TEE / enclave | How it works ("enclave's Intel TDX quote"), Playground ("checked enclave") | Replace | "sealed server" |
| attested / Attested providers | stat label | Replace | "checked" ("1 checked server online") |
| quote / hardware's proof | How it works, hero | Replace | "proof" ("a signed proof from the chip of exactly what software is running") |
| MRTD | illustration badge, disclosure, How it works | Cut from overview; hide | In details: "MRTD: fingerprint of the server's boot image." |
| RTMR3 | disclosure, How it works | Hide | "RTMR3: fingerprint of the app running inside." |
| pinned values / pins | How it works, disclosure summary | Replace | "the fingerprints we published" |
| SPKI / TLS key (SPKI SHA-256) | disclosure | Hide | "the server's connection key" |
| advisories / "Up to date, 0 advisories" | stat strip | Hide | "No known security problems with this hardware." |
| DCAP | spec, not on overview | Keep off the overview | |
| EIP-712 / signed voucher | How it works | Replace | "You sign a tiny IOU for each reply. Nothing is charged while you chat." Keep "EIP-712" in details only. |
| EIP-191 | spec, registry signing | Keep off the overview | |
| off-chain / on-chain | How it works | Replace | "while you chat" / "later, in one payment" |
| keeper | How it works, settlements footnote | Cut | "FreePi bundles your IOUs and pays the server later." |
| settle / settlement / Jobs settled / Cost to settle | stat strip, How it works, table | Replace or hide | "pay out". Remove "Cost to settle a job" entirely from the overview. |
| batch / batches | How it works, stat, table | Hide | |
| gas / gas used / gas per job | stat strip, How it works, table | Cut from overview | The user never pays gas directly in this flow (not verified; if they do, say "a fraction of a cent in network fees"). |
| transaction hash, block, BaseScan | table | Hide | |
| Base / Base Sepolia | eyebrow, fine print, table headline, footer | Replace | Overview: "a test network". Details: "Base Sepolia, Coinbase's test network for Base." |
| testnet | row pill, eyebrow, fine print | Replace | "Preview, uses free test money." |
| USDC / test USDC / micro-USDC | row, lede, stat, footer | Replace | "test dollars (test USDC)" once, then "test dollars". |
| per token | row, lede | Keep, it is a developer term | |
| registry / registry signer / signature valid | stat strip, quickstart lede, command | Replace | "the list of checked servers, signed by FreePi". Keep `--registry-signer` in the command but explain the flag below it in one line. |
| `timp` / TIMP protocol | button, quickstart, footer | Explain once | "`timp` is a small program that runs on your computer and talks to the sealed server for you." |
| proxy / OpenAI-compatible API on 127.0.0.1:8787 | quickstart lede | Keep, add plain gloss | "It gives you a local OpenAI-style endpoint at `http://127.0.0.1:8787/v1`." |
| encrypted answer recovered from Base logs | How it works | Hide | Overview: "If your connection drops, you can still get the reply." |
| provider / Run a provider | tabs | Keep "provider" but demote "Run a provider" | |

---

## The Simpler Version

Four sections on the overview, then a collapsed Technical details. Copy is proposed, in FreePi's voice (short, plain, "free" where true). Unknown facts are marked TBD.

### 1. Hero

- Eyebrow: **PREVIEW · FREE TEST MONEY**
- Headline: **Private AI you can check.** (unchanged)
- Lede: **Your prompts run on a sealed server that even its owner can't look inside. Before sending anything, a small program on your computer checks the server's proof. If the check fails, nothing is sent.**
- Primary button: **Watch a real run** (goes to the recorded run, no install)
- Secondary button: **Use it from your code** (scrolls to section 3)
- Fine print: **Preview on a test network. You pay with free test dollars, so nothing costs real money.**
- Illustration: keep; badge reads **Proof checked** with no hash.

Tabs: keep Overview / Providers / Playground. Move "Run a provider" out of the tabs into the footer links and the Providers page ("Have the hardware? Run a provider").

### 2. How it works (three steps, no jargon)

- **1. Check.** `timp` asks the server for a signed proof from its chip and compares it with the fingerprints we published. If anything differs, it refuses to connect.
- **2. Chat.** Your prompts are encrypted to the sealed server. Replies stream back at normal speed.
- **3. Pay later.** You sign a tiny IOU for each reply. FreePi bundles them and pays the server in one go, so there is no waiting and no per-message fee.

One line under the steps: **Open source (MIT). Read exactly what is checked in the technical details below.**

### 3. Try it from your code

- Headline: **One command, then use any OpenAI client.** (unchanged)
- Lede: **`timp` runs on your computer, checks the server, and gives you an OpenAI-style endpoint at `http://127.0.0.1:8787/v1`. Your keys stay on your machine.**
- What you need: **Python 3.x (TBD version) and a test wallet with test dollars. How to get test dollars: TBD.**
- Step 1: install command (TBD; today the mockup shows `pip install -e ./protocol`, which needs a cloned repo; a `pip install timp` or one-line installer would match FreePi's other products).
- Step 2: the `timp up` command, with one line below it: **The two flags point `timp` at FreePi's signed list of checked servers.**
- Step 3: a 3-line `curl` or Python snippet calling `127.0.0.1:8787/v1/chat/completions`.
- Link: **Prefer a browser? Open the playground** (it connects once `timp` is running).

### 4. Good to know (FAQ, like the Free Web Search page)

- **Does it cost money?** Not during the preview. You pay with test dollars that have no value.
- **What does "private" mean here?** The server runs inside sealed hardware. Its owner can't read your prompts, and `timp` checks that before every connection.
- **What can go wrong?** If the server's proof doesn't match, `timp` refuses to connect. If your connection drops mid-reply, you can still recover the reply.
- **Which models?** TBD.
- **Who runs the servers?** Independent providers. See the Providers tab.

### Technical details (collapsed `<details>` at the bottom, or the Providers / Docs pages)

Everything removed above moves here, unchanged in substance:
- The four stats (checked providers, Intel TDX status and advisories, cost to settle a job in gas, jobs settled).
- Hardware measurements: MRTD, RTMR3, TLS key (SPKI SHA-256), each with a one-line plain gloss.
- Protocol terms: EIP-712 vouchers, keeper, batches of up to 16 jobs, ~78.8k gas per job, recovery from Base logs.
- Recent settlements table with BaseScan links.
- Network: Base Sepolia, test USDC, registry URL and signer address.

---

## Clarity Issues

1. **The primary button sends every first-time visitor to a setup screen.** "Try the playground" (index.html 273) goes to `pg-off`, "No local proxy found" (index.html 429). A visitor who wanted to try it gets two commands instead. Fix: make the primary action the recorded run, which needs no install.
2. **The quickstart is missing its install step and its prerequisites.** The overview command starts with `timp up` (overview.png quickstart). The install step only appears on the Playground screen, and assumes a cloned repo. Wallet and test USDC are never mentioned on the overview.
3. **The homepage row breaks the "free" pattern without explaining why.** Every other row says free or no card; this row says "Pay per token in USDC" (home.png). Say it is test money during the preview.
4. **The stat strip answers questions the visitor did not ask, in the biggest type on the page.** "~$0.0012 Cost to settle a job" is not what the user pays for a reply; a newcomer will read it as the price. "1 attested provider" reads as fragile.
5. **The settlements table is empty on phone.** overview-390.png shows the headline "Every batch is on Base." and caption, then a blank gap of roughly 250 px with no table.
6. **Pronoun with no subject in the lede.** "Before a word leaves your machine, it checks the hardware's proof." The visitor has not yet been told there is a local program, so "it" is unclear. Name `timp` or "a small program on your computer".
7. **The same numbers appear in different formats.** "78,776 gas per job", "about 78.8k gas each", "78,776" in the table. Pick one place (Technical details) and one format.
8. **The "Run `timp up`" button looks like a command but is a scroll link.** Monospace text inside a button suggests it runs something. Rename to plain words.
9. **"Run a provider" sits in the visitor's tab bar.** It is for hardware operators, a different audience, and adds a fourth choice next to the hero buttons.
