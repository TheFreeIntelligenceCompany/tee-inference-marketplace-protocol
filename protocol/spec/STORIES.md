# User journeys and stories

Who uses the open market, what each of them needs, and which software gives it to them.
[MARKET.md](MARKET.md) describes how the market works and how it resists attacks.

**Status:** *Works* names the test that walks through the story (`tests/test_market.py` unless noted, with
simulated hardware). *Partly* and *Missing* say what is absent. *Decision* waits for the owner.

| Role | Wants | Pays | Earns | Software |
| --- | --- | --- | --- | --- |
| Provider | Sell time on a GPU machine | Bond, listing fee, gas | Price of each answer | `timp market`, provider image |
| Consumer: user | Private answers for their own money | Answers, gas | | `timp`, Python SDK, Typo |
| Consumer: third party | Sell or give answers to its own users | Answers, gas | Its own markup | `timp up` behind its API, FreePi |
| Keeper | Turn finished jobs into money on the chain | Gas | What the provider agrees to pay | `python -m timp.keeper` |
| Creator | Keep the market running and earn from it | Development, hosting | Listing fee | Contracts, releases, policy |

## Provider

**Journey:** get a GPU machine → choose payee and prices → start the approved software → check it → post a bond
and list → buy one answer from it → run a keeper → collect earnings → renew, change price, restart → leave.

| # | Story | Command | Status |
| --- | --- | --- | --- |
| P1 | I know what I need and what I can earn before I spend money: supported hardware, bond, fee, gas, prices of others. | `timp market list <model>` | Partly: `list` shows bonds and prices. Hardware and fee need a page (N2) |
| P2 | I start the approved software without editing measured text by hand. | `render_compose.py --market` | Partly: works, but no image with the market code is released (O6) |
| P3 | I check my machine before I pay. I see the first failure, and for changed software the line that differs. | `timp market check <url>` | Works: `test_provider_life_cycle`, `test_common_mistakes_get_a_sentence` |
| P4 | I list without asking anyone, and see my number and expiry date. Mistakes are refused before they cost money. | `timp market register` | Works: `test_provider_life_cycle`, `test_common_mistakes_get_a_sentence` |
| P5 | I buy one answer from my own machine, because `check` does not prove that the model and payments work. | `timp chat --provider <url>` | Works: `test_buyer_commands` |
| P6 | I see what buyers see, and the state of my listing. | `timp market list`, `show <id>` | Works: `test_provider_life_cycle` |
| P7 | Buyers pay my address. Nobody can hold or redirect the money, or list my machine as theirs. | none | Works: `test_provider_is_paid_after_a_restart`, `test_copied_listing_neither_wins_nor_blocks_the_owner` |
| P8 | My finished jobs become money, by my own keeper or by one that I hire. | see Keeper | Works: `test_provider_is_paid_after_a_restart` |
| P9 | I move my earnings to my wallet. | `timp market collect` | Works: `test_provider_is_paid_after_a_restart` |
| P10 | I know when it is safe to restart, so that I lose no unpaid job. | none | Missing: a drain command that stops new jobs and says when all are settled |
| P11 | After a restart, my keeper accepts the new keys without a hand-edited file. | none | Partly: works by hand. `test_provider_is_paid_after_a_restart` |
| P12 | I change my price or address. | `timp market update` | Works: `test_provider_life_cycle`, `test_update_refuses_a_machine_with_another_model` |
| P13 | I stay listed. I am warned before my fee runs out, and have 14 days in which only I can act. | `timp market renew` | Partly: renewal and the 14 days work, `test_provider_life_cycle`. No warning (N3) |
| P14 | I leave and get my whole bond back after 7 days. A mistyped address is refused. | `exit`, `withdraw` | Works: `test_provider_life_cycle`, `test_bond_is_not_sent_to_a_mistyped_address` |
| P15 | A command that did nothing never says that it worked. | all | Works: `test_commands_refuse_an_address_without_a_market` |
| P16 | Rivals cannot fill my server with idle connections or bury me under fake listings. | none | Works: `test_idle_connections_do_not_keep_buyers_out`, `test_known_good_provider_survives_a_flood` |
| P17 | I see jobs, earnings, errors and unsettled value over time. | none | Missing: provider page (N2) |

## Consumer

### A user with their own wallet (reference client: Typo)

**Journey:** install → create or import a wallet → back it up → add USDC and a little ETH → pick a model → ask →
see answer and cost → top up → take back what is left. Typo starts `timp up`, a proxy on the user's computer
with the OpenAI interface, so checks of machines stay in one code base.

| # | Story | Software | Status |
| --- | --- | --- | --- |
| C1 | I name a model and get an answer. The client finds, checks and pays a provider. | `timp chat`, SDK, `timp up` | Works: `test_buyer_commands`, `test_buyer_uses_the_openai_interface` |
| C2 | My prompt only reaches approved software on genuine hardware, checked before anything private is sent. | client | Works: `test_changed_software_is_refused`, `test_quote_without_intel_signature_is_refused` |
| C3 | I pay the listed price or less, never more than I signed for. | client | Works: `test_listed_price_must_match_machine` |
| C4 | A bad provider costs me a retry, not my money. The next request avoids it, also under another name. | client | Works: `test_buyer_moves_on_after_failure`, `test_second_name_does_not_clear_a_bad_record` |
| C5 | One brief fault does not leave me without service. | client | Works: `test_one_brief_fault_does_not_lose_the_only_provider`, `test_restart_during_parallel_requests_counts_once`, `test_outage_at_intel_is_not_held_against_providers` |
| C6 | My own bad request does not count against providers. | client | Works: `test_a_request_that_the_model_refuses_blames_nobody` |
| C7 | I get the answer that I paid for, also when my disk is full or my connection drops. | client | Works: `test_paid_answer_survives_a_broken_history_file` |
| C8 | I take back unused deposits after their deadline. | `timp reclaim` | Works: `test_buyer_gets_an_unused_deposit_back_with_reclaim` |
| C9 | I lose my computer or my wallet file, restore my key, and still find all my deposits. | `timp reclaim` | Missing: it only knows channels in the local file |
| C10 | Unused deposits come back without my doing anything. | `timp up` | Missing: `reclaim` is manual |
| C11 | I set a limit per day. When it is reached I am told, and tomorrow it works again. | client | Missing: the budget is one total for all time |
| C12 | I use my own rules: price cap, minimum bond, accepted software and hardware. | policy file | Works: `test_processor_allowlist`, `test_expired_departed_and_small_listings_are_not_used` |
| C13 | I see balance, locked deposits, spending, and the cost of each answer. | `timp status`, Typo footer | Partly: `status` and the header `x-timp-charge` exist. Typo does not show it |
| C14 | I create, back up and import a wallet in the app. My agent's tools cannot read the key. | Typo | Missing in Typo: no import or backup, the key file is not on its deny list |
| C15 | The app starts the proxy itself, with one port and one token. | Typo | Missing in Typo: ports 8787 and 18799 and the default token do not match |
| C16 | I read a long answer while it is written, and can stop it. | client, provider | Missing: in the market the whole answer is checked first |
| C17 | A coding agent gets long answers. If one is cut off, it is told so. | provider | Partly: at most about 4,000 tokens per answer |

### A third party that pays for its users (reference buyer: the FreePi API)

**Journey:** fund one wallet → run one `timp up` behind the API → set limits → users pay in credits, dollars or not
at all → the API pays USDC per answer → match chain, proxy and own accounts → alerts → return unused deposits.

Two modes. **Blind:** the user's program checks the machine and encrypts to it, and the third party only pays.
**Trusted:** the third party sends the prompt and can read it. The contract always sees the third party as buyer.

| # | Story | Software | Status |
| --- | --- | --- | --- |
| T1 | I pay for my users from one wallet, with many requests at once. | `timp up` | Partly: one process per wallet. Two processes can each spend the budget |
| T2 | My users' prompts stay hidden from me, and their program can prove it. | user's client + `timp up` | Partly: works for one fixed machine in FreePi. In the market, the user's program must be able to name the machine that it sealed to |
| T3 | My users do not have to trust me about which machines are genuine. | user's client | Missing: the FreePi client takes the approved values from FreePi. It needs a policy from an independent signer (O7) |
| T4 | I know what each answer cost and for which user, and bill from that. | headers of `timp up` | Partly: `x-timp-charge`, `x-timp-job` and `x-timp-channel` exist. FreePi ignores them |
| T5 | A retry after a lost connection does not pay twice. | `Idempotency-Key` | Partly: `timp up` accepts it. FreePi does not send it |
| T6 | I cap spending per day and the sum that is locked at any time. | `timp up` | Missing: see C11 |
| T7 | Unused deposits return by themselves. | `timp up` | Missing: see C10 |
| T8 | I am warned about low USDC, low ETH, no provider and failed answers. | `/healthz` of `timp up` | Partly: shows the wallet. No thresholds |
| T9 | My books match the chain every day. | export | Missing: a list of jobs with cost, channel and settlement state |
| T10 | If the private route fails, my API says so. It never sends the prompt elsewhere in plain text. | FreePi | Works in FreePi: that route has one step and no fallback |

## Keeper

A keeper reads finished jobs from a provider's outbox and submits them to the payment contract. It sees
encrypted answers, token counts and buyer addresses, never prompts. It cannot redirect money. It pays gas.

**Journey, own keeper:** make a key with some ETH → copy two values from `timp market check` → run it all the
time → watch it. **Journey, business:** agree a price with a provider → get its outbox token → add it →
settle → send an invoice.

| # | Story | Software | Status |
| --- | --- | --- | --- |
| K1 | I settle the jobs of a provider that gives me its outbox token. The contract needs no permission. | `timp.keeper` | Works: `test_provider_is_paid_after_a_restart` |
| K2 | I serve many providers with one keeper. | `--providers-config` | Partly: the command does, the Docker runner serves one |
| K3 | If I am down for an hour, nobody loses money. | client, keeper | Missing: a payment authorization lasts 5 minutes, so jobs older than that cannot be settled |
| K4 | I wait and settle several jobs together when that saves gas. | `--min-batch-size` | Missing in practice: every job counts as urgent, because 5 minutes is also the urgency limit |
| K5 | I refuse jobs that cost more gas than they are worth. | `--max-gas-to-value-ratio` | Partly: same cause as K4 |
| K6 | A crash in the middle of a transaction neither pays twice nor loses a job. | keeper state file | Works: `test_wal_persisted_before_send_raw_transaction_and_survives_crash`, `test_ambiguous_send_timeout_and_failed_nonce_lookup_retain_intent` |
| K7 | Another keeper that settles the same job costs me little. | keeper | Works: checked before sending. A tie costs gas |
| K8 | A provider that restarts does not need me to edit a file and restart. | `--providers-config` | Missing: read once at start |
| K9 | I am warned about low gas, a fee cap that stops me, old jobs and expired jobs. | `/healthz`, `/api/status` | Partly: shown, no alert for old or expired jobs |
| K10 | I am paid for my work. | agreement with the provider | Partly: outside the protocol. A share in the contract needs a new version (O3) |
| K11 | A provider can take away my access without cutting off its other keepers. | outbox token | Missing: one token per machine |

## Creator

| # | Story | Status |
| --- | --- | --- |
| O1 | I earn a listing fee, set at deployment, up to 10% of the bond per 30 days. It goes to an address that I choose, and anyone can trigger the payment. | Works: `test_reentrancy_sweepTwicePaysOnce`, `testFuzz_feeFor_isCeilAndAtMostBond` (Solidity) |
| O2 | I can compute my income from public data before I choose the fee. | Partly: income = listings × bond × fee. It does not grow with use |
| O3 | I earn a share of every answer. | Decision: needs a new version of the payment contract, see below |
| O4 | I can release a new contract version without taking anyone's money or trust. | Decision: see below |
| O5 | Clients, providers and keepers learn about a new version, and both versions work during the change. | Missing: addresses are settings and constants in several places |
| O6 | I release provider images, and anyone can rebuild them and compare. | Partly: images exist for the fixed provider, not for the market |
| O7 | I publish a signed policy. A new image is accepted next to the old one until providers have moved. | Partly: a policy can hold several versions. No signature or publication |
| O8 | If software that I approved is broken, I can withdraw approval quickly. | Missing: same release file as O5 |
| O9 | I deploy the market with one checked command, first on a test network. | Missing: the deploy script covers only the payment contract |

### Income from use (O3)

A fee per answer belongs in the payment contract: `settle` credits the provider with 100% minus the fee and the
creator with the fee, both fixed at deployment. The buyer still pays exactly the signed amount. A fee outside the
contract can be skipped by a modified client or provider. The contract cannot stop somebody from deploying a copy
without a fee. What keeps users is the policy, the releases and the list of providers.

### Upgrades (O4, O5)

**Proposal: new versions next to old ones, no upgradeable contract.** Buyers and providers trust the contracts
because nobody can change them, and an upgrade key could take every deposit. Deposits last about an hour, so a
payment contract is empty soon after clients move. A listing moves with `exit`, 7 days' wait and `register`.

One signed release file names contracts, policies and minimum versions, with a serial number and an expiry
date. Clients accept only a newer serial number, use the newest payment contract that both sides support, and
finish old deposits on the old one. Keepers serve every version in the file.

## Software around the market

| # | Software | Needed for | Status |
| --- | --- | --- | --- |
| N1 | **Indexer.** Reads events of both contracts: listings, price history, bonds, deposits, settled amounts, fees. Anyone can run it, and no client depends on it. | N2, N4, O2 | Missing |
| N2 | **Website.** For providers: requirements, current prices, my listing and earnings. For users: models, prices, how to start. | P1, P17 | Missing. The present sites know one fixed machine |
| N3 | **Alerts** for expiry of a listing, unsettled jobs, low gas and low balance. | P13, K9, T8 | Missing |
| N4 | **Analytics** for the creator: income, active providers, volume, new and returning wallets. Public data only, never prompts. | O2 | Missing |
| N5 | **Prober.** Regularly runs `timp market check` and buys a small answer from every listing. Publishes uptime, speed and the result of the check. | N6 | Missing |
| N6 | **Reputation.** Each client keeps its own record of failures, which nobody can fake. A public score may only use what costs something to fake: probe results, bond, age of the listing. Volume, number of jobs and number of buyers do not count: a provider can buy from itself for little more than gas. | C4 | Partly: private record works. No public score |
| N7 | **Faucet and test market**, so that every journey can be walked without real money. | all | Partly: faucet exists, market is not deployed |
