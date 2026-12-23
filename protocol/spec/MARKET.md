# Open provider market

Any operator can list a machine, and any buyer can use it, without anyone's approval. Listing is
open; **trust is not granted by listing**. Each buyer's client checks the machine itself before it
sends money or a prompt.

Status: built and tested locally. Not deployed on any public chain.

## Parts

| Part | Where | Job |
| --- | --- | --- |
| `ProviderMarket` contract | `contracts/src/ProviderMarket.sol` | Holds listings, bonds and listing fees. No owner, no pause, no upgrade, no slashing. |
| `DeliveryChannel` contract | already live on Base, unchanged | Holds buyer deposits and pays providers. The market never touches this money. |
| Market client | `timp/market.py` | Reads listings, picks which to contact, checks the machine, ranks by price. |
| Buyer client | `timp/client.py` | Existing payment and inference code, fed by the market client. |
| Provider | `timp/provider.py`, `timp/enclave.py` | Existing provider, plus the two changes in "Changes inside the machine". |
| Policy file | supplied to each buyer | Which software, hardware platforms and GPUs this buyer accepts. |

The policy file is what replaces a gatekeeper. Anyone can publish one, and a buyer can edit it. None is
published yet, because the market software has no released image. A provider that runs published software needs nobody's permission to satisfy it.

## User stories

Each story names the test that walks through it. All tests are in `tests/test_market.py` unless noted.
Tests use simulated hardware.

### Provider: start earning

| # | Story | Command | Test |
| --- | --- | --- | --- |
| S1 | **I check my machine before I pay anything.** I see the first check that fails, and for changed software the line that differs. | `timp market check <url>` | `test_provider_life_cycle`, `test_common_mistakes_get_a_sentence` |
| S2 | **I buy one answer from my own machine.** `check` proves identity and software. Only a purchase proves that the model, the blockchain node and payments work. A machine must be listed first. | `timp chat --provider <url>` | `test_buyer_commands` |
| S3 | **I list without asking anyone.** I post a bond and pay the first fee. I see my listing number and its expiry date. The command refuses a bond that buyers would skip, a second listing for one address, and a balance that is too low. | `timp market register <url> --bond N` | `test_provider_life_cycle`, `test_common_mistakes_get_a_sentence` |
| S4 | **I see what buyers see,** and the state, expiry date and bond of my listing. | `timp market list <model>`, `show <id>` | `test_provider_life_cycle` |

### Provider: get paid

| # | Story | Command | Test |
| --- | --- | --- | --- |
| S5 | **Buyers pay my address, and the market cannot hold or redirect the money.** | none | `test_provider_is_paid_after_a_restart` |
| S6 | **My finished jobs are settled.** I run a keeper with my outbox token. Without one, I am not paid. | `python -m timp.keeper` | `test_provider_is_paid_after_a_restart` |
| S7 | **I move my earnings to my wallet.** | `timp market collect` | `test_provider_is_paid_after_a_restart` |
| S8 | **I restart without losing money.** I settle first. The keeper then accepts the jobs of the old key and of the new one. | see "Getting paid" | `test_provider_is_paid_after_a_restart` |

### Provider: change or leave

| # | Story | Command | Test |
| --- | --- | --- | --- |
| S9 | **I change my price or address.** I redeploy, then update the listing. The command refuses a machine with another model. | `timp market update <id> <url>` | `test_provider_life_cycle`, `test_update_refuses_a_machine_with_another_model` |
| S10 | **I stay listed.** Each renewal adds 30 days, up to two periods ahead. After expiry buyers no longer see me, and for 14 days only a renewal is possible. | `timp market renew <id>` | `test_provider_life_cycle`, `test_prune_afterExpiryByStrangerPaysOnlyProvider` (Solidity) |
| S11 | **I leave and get my whole bond back** after 7 days, at my address or another one. A mistyped address is refused. | `timp market exit <id>`, `withdraw <id>` | `test_provider_life_cycle`, `test_bond_is_not_sent_to_a_mistyped_address` |
| S12 | **A command that did nothing never says that it worked.** | all | `test_commands_refuse_an_address_without_a_market` |
| S13 | **Nobody can list my machine as theirs, block me with copies, or fill my server with idle connections.** | none | `test_copied_listing_neither_wins_nor_blocks_the_owner`, `test_idle_connections_do_not_keep_buyers_out` |

### Buyer

| # | Story | Command | Test |
| --- | --- | --- | --- |
| S14 | **I name a model and get an answer,** from the command line or with the OpenAI interface. The client finds, checks and pays a provider. | `timp chat --market A --market-policy F` | `test_buyer_commands`, `test_buyer_uses_the_openai_interface` |
| S15 | **My prompt only reaches approved software on genuine hardware.** This is checked before anything private is sent. | none | `test_changed_software_is_refused`, `test_quote_without_intel_signature_is_refused` |
| S16 | **I pay the listed price or less,** never more than the maximum that I signed for that request. | none | `test_listed_price_must_match_machine` |
| S17 | **A bad provider costs me a retry, not my money.** The next request avoids it, also under another name. | none | `test_buyer_moves_on_after_failure`, `test_second_name_does_not_clear_a_bad_record` |
| S18 | **One brief fault does not leave me without service,** also when only one provider exists, it restarts, or Intel's service is down. | none | `test_one_brief_fault_does_not_lose_the_only_provider`, `test_restart_during_parallel_requests_counts_once`, `test_outage_at_intel_is_not_held_against_providers` |
| S19 | **My own bad request does not count against providers.** | none | `test_a_request_that_the_model_refuses_blames_nobody` |
| S20 | **I get the answer that I paid for,** also when my disk is full. | none | `test_paid_answer_survives_a_broken_history_file` |
| S21 | **I take back unused deposits after their deadline.** This does not happen by itself. | `timp reclaim` | `test_buyer_gets_an_unused_deposit_back_with_reclaim` |
| S22 | **I use my own rules:** price cap, minimum bond, accepted software, hardware and processors. | policy file | `test_processor_allowlist`, `test_expired_departed_and_small_listings_are_not_used` |

### Everyone else

| # | Story | Command | Test |
| --- | --- | --- | --- |
| S23 | **I publish a policy** for software that I trust, and buyers can use it. | `render_compose.py --market-policy` | every test uses such a policy |
| S24 | **I settle for any provider that gives me its outbox token.** The contract needs no permission. | `python -m timp.keeper` | `test_provider_is_paid_after_a_restart` |
| S25 | **I remove a listing that expired more than 14 days ago.** | `timp market prune <id>` | `test_prune_afterExpiryByStrangerPaysOnlyProvider` (Solidity) |

## How a buyer picks a provider

1. Read every listing for the model from the chain, at one block. Above 20,000 it reads a random sample.
2. Drop listings that are expired, over the price cap, under the minimum bond, or have an unsafe URL.
3. Order the rest: up to 5 providers that worked before, then alternate **the largest bonds** with a
   **random order weighted by bond**.
4. Contact 16 machines at once, each with a hard time limit. If fewer than 3 pass, contact 32, then 64
   at a time, for up to 2 minutes or 1,000 machines.
5. For each machine check: genuine Intel signature, approved platform, boot log matches the signed
   register, boot log measures this exact configuration, configuration equals approved software with
   only the payee and price changed, genuine approved GPU, and payee and price equal the listing.
6. Use the cheapest machine that passed. If it fails before the payment authorization, use the next one
   at once. After the authorization, this request fails and the next request avoids that machine. If no
   other machine passes, the client tries one that worked before again.
7. Check known providers again every 5 minutes, and search the whole market again every hour. Both run in
   the background while the buyer has a working provider. A new program tries known providers first.

## What a flood costs and does

Names that point at a genuine machine pass or mismatch instead of failing. The client leaves such a name
alone for 10 minutes, unless its listing changes.

Measured with one honest provider among 2,000 fakes at the 25 USDC minimum bond, half of them slow on
purpose. That ties up $50,000 in bonds and costs $500 in fees each month.

| Buyer | Honest provider's bond | Result |
| --- | --- | --- |
| Used this provider before | any | reconnects in under 0.1 s |
| New | 26 USDC | contacted first in 100 of 100 orderings |
| New | 25 USDC, equal to the fakes | found on the third search, after 216 s |

A provider is therefore visible to new buyers when it bonds more than the fakes do. To push it out of
the first 16 contacts, an attacker needs about 8 listings that each bond more than it does.

## Attacks

"Test" names the check in `tests/test_market.py` (Python) or `contracts/test/ProviderMarket.t.sol` (Solidity).

### Dishonest provider

| # | Attack | Defence | Test |
| --- | --- | --- | --- |
| P1 | Run changed software that logs prompts or inflates token counts | The signed boot log must measure approved software exactly | `test_changed_software_is_refused` |
| P1b | Start own software once, leave a container on the disk, then start approved software next to it | Approved configurations must wipe the disk at every start and lock it with a random key. A policy without this is refused | `test_policy_refuses_software_that_starts_on_a_used_disk` |
| P2 | Fake the hardware | Intel's signature is required, and there is no option to skip it | `test_quote_without_intel_signature_is_refused` |
| P3 | Send a genuine report from another machine | The report covers this connection's TLS key and signing key | `test_replayed_report_is_refused` |
| P4 | Run own software under the same app, copy the keys, then switch to approved software | Market software makes new random keys at each start, inside the machine | `test_keys_are_not_recoverable_from_the_app` |
| P5 | List a low price and charge a high one | The price is part of the measured configuration and must equal the listing | `test_listed_price_must_match_machine` |
| P6 | Take the deposit and go offline | The client opens small channels, avoids the provider next time, also under another name, asks for everything it needs before it deposits, and can reclaim unused money after the deadline | `test_buyer_moves_on_after_failure`, `test_refusal_before_payment_costs_no_deposit`, `test_second_name_does_not_clear_a_bad_record` |
| P6b | Pass the check, then have the network answer with errors or one byte at a time | Every later connection has the same address check and total time limit. Only errors about the request itself, from the checked machine, count as the buyer's fault. The client decides by where an error came from, never by its text | `test_network_that_turns_hostile_after_the_search`, `test_only_faults_of_the_provider_count_against_it` |
| P6c | Give approved software a dishonest blockchain connection, so that it refuses paid work | Such refusals count against the provider | `test_buyer_moves_on_after_failure` |
| P7 | Pass the GPU check with an unprotected GPU | NVIDIA evidence is verified by the buyer. Required on Base mainnet | `test_mainnet_policy_requires_gpu_check` |
| P8 | Hide something in the configuration document, such as duplicate JSON keys or an extra start-up script | Duplicate keys are refused and every field must equal the approved value | `test_changed_software_is_refused` |

### Attacks on other providers

| # | Attack | Defence | Test |
| --- | --- | --- | --- |
| R1 | List a rival's URL under my name to collect its earnings | The machine's own payee must equal the listing owner | `test_copied_listing_neither_wins_nor_blocks_the_owner` |
| R2 | Copy a rival's URL so buyers mark that machine as bad | Each machine is contacted once and compared with every listing for it. Only the copy fails, also when it names another model | same test, `test_unmatched_listing_is_not_held_against_the_machine` |
| R3 | Fill the list with fakes so rivals are never contacted | Largest bonds first, a random share for others, a running fee, and providers that worked before go first. The fee recurs only if someone removes expired listings. See the measurements above | `test_many_small_fakes_cannot_hide_a_larger_bond`, `test_newcomers_are_reached_in_proportion_to_their_bond`, `test_known_good_provider_survives_a_flood`, `test_names_for_a_genuine_machine_are_not_contacted_in_every_search` |
| R4 | Send junk check requests until a rival refuses new buyers | Buyers all use the same recent block hash as their challenge, so one report serves everyone and does not count against the limit | `test_junk_challenges_do_not_block_buyers`, `test_buyer_and_provider_may_be_some_blocks_apart` |
| R4b | Open idle connections until a rival has no free slot | A nearly full server drops its oldest connection without paid work | `test_idle_connections_do_not_keep_buyers_out`, `test_full_server_never_drops_paid_work` |
| R5 | Point listings at a victim's website to flood it | One short contact per name and port, then failed ones are left alone. Someone who lists many names for one victim causes up to 1,000 small requests per new buyer | `test_one_probe_per_address` |

### Attacks on buyers' clients

| # | Attack | Defence | Test |
| --- | --- | --- | --- |
| B1 | List a URL inside the buyer's own network | The connected address must be public. The client connects to the exact address it checked, so changing DNS does not help | `test_private_addresses_are_refused` |
| B2 | Answer one byte at a time, or never | A hard limit on the whole exchange, name lookup included. A stuck check never delays the next group | `test_slow_machine_cannot_stall_search`, `test_stuck_machines_do_not_harm_later_ones` |
| B3 | Send a huge or malformed answer | Size limits, and any error rejects only that machine | `test_malformed_reports_are_refused` |
| B3b | List a URL with invalid bytes, so that reading the page fails for everyone | URLs are raw bytes and are decoded one by one | `test_one_invalid_listing_does_not_hide_the_others` |
| B3c | List one machine under several names, so that slower honest machines are cut off | Machines are counted by their key, not their name | `test_many_names_for_one_machine_do_not_cut_off_slower_ones` |
| B3d | Make every search slow for buyers who have a working provider | Known providers are tried first and searches run in the background | `test_known_provider_is_used_while_the_market_is_searched` |
| B4 | Put terminal control characters in a URL | Only plain `https://host[:port]` is accepted | `test_unsafe_urls_are_refused` |

### Attacks on the contract

| # | Attack | Defence | Test |
| --- | --- | --- | --- |
| C1 | Take another provider's bond, or withdraw twice | Only the owner can withdraw, state changes before transfer | Foundry unit tests and invariant |
| C2 | Borrow a large bond briefly to dominate selection | The fee is charged at once and the bond is locked for 7 days after leaving | `test_exit_locks_bond` |
| C3 | Block listings by making the fee transfer fail | Fees stay in the contract and are swept separately | `test_blocked_fee_recipient_does_not_stop_market` |
| C4 | Break removal so dead listings pile up | Constant-time removal, open to anyone 14 days after a listing expires | Foundry unit tests |
| C6 | Deploy with a fee recipient that can never be paid | The constructor refuses it | `test_constructor_refusesUnsweepableFeeRecipient` |
| C5 | Remove a rival in the same second that its fee runs out, or while a pause of USDC blocks renewals | The 14 days are reserved for a late renewal | `test_prune_afterExpiryByStrangerPaysOnlyProvider` |

### Attacks by buyers

| # | Attack | Defence |
| --- | --- | --- |
| U1 | Ask for work and not pay | The provider starts only after a signed, funded authorization. Anyone can settle it |
| U2 | Many tiny jobs that cost more to settle than they earn | The buyer pays per job too, claims settle up to 16 at a time, and the keeper can hold uneconomic batches |
| U3 | Hold connections open | Existing handshake, header and total time limits, and a connection cap |

## Changes inside the machine

These ship in the provider image, so a market launch needs a new image build.

- **New keys at each start** (`TIMP_EPHEMERAL_KEYS=1`). The current keys come from the *app*, which
  its owner can later point at different software. A restart therefore changes the machine's
  identity: buyers re-check it and open a new channel, and old deposits return at their deadline.
- **Shared challenge.** The report for the current block-hash challenge is made once and reused.
- The report includes the configuration document, so that buyers can compare it with the signed log.
- **Two settings come from a file** (`/run/timp-operator.json`): the RPC URL and the outbox token.

A market machine must start empty. dstack measures the configuration but not the data disk, and Docker
restarts containers that it finds on that disk. The approved configuration therefore sets
`requirements.ephemeral_data_disk` and `key_provider: "none"`, and needs dstack 0.6.3 or later. It has
three costs: every start downloads the images and the model again, there are no encrypted variables,
and there is no dstack gateway, so the operator publishes port 8788 directly.

## Running a provider

You need a released provider image that contains the market code. The digests in
`enclave/base-mainnet.env` are older and do not.

1. Set the image digests, contract, payee (`TIMP_PROVIDER_ADDRESS`, with `0x`) and prices (`TIMP_RATES`, four
   numbers without spaces) in a copy of `enclave/base-mainnet.env`. Change nothing else: buyers accept only
   the approved text. Then write the machine's configuration:

       set -a; . ./my-provider.env; set +a
       python3 enclave/render_compose.py --market enclave/docker-compose.gpu-tdx.yml > app-compose.json

2. Start the machine with that file and with a dstack user config that holds
   `{"TIMP_RPC_URL": "...", "TIMP_OUTBOX_TOKEN": "..."}`.
3. Check, list, and buy one answer:

       export TIMP_RPC_URL=... TIMP_MARKET_ADDRESS=0x... TIMP_MARKET_POLICY=policy.json
       export TIMP_CONTRACT_ADDRESS=0x...
       timp market check https://host:8788
       timp market register https://host:8788 --bond 100000000 --private-key-file key
       timp chat --provider https://host:8788 --model MODEL --private-key-file buyer-key "hello"

### Getting paid

A finished job is money only after a keeper has settled it. Write `keeper.json` with the two values that
`timp market check` prints:

    {"https://host:8788": {
      "outbox_token": "...",
      "tls_spki_sha256": "TLS key",
      "allowed_identities": [["0xYourPayee", "0xMeter"]]}}

Run the keeper all the time, with its own key that holds some ETH for gas:

    export TIMP_KEEPER_PRIVATE_KEY=...
    python -m timp.keeper --providers-config keeper.json --tx-state-path keeper-tx.json

Move settled earnings to your wallet:

    timp market collect --private-key-file key

**Before every restart, let the keeper settle all jobs.** A machine restart erases the disk and with it every
job that is not settled. Each start also makes a new meter and TLS key. After it, run `timp market check`
again, replace `tls_spki_sha256`, and add the new meter to `allowed_identities`. Keep the old pair until its
jobs are settled.

### Publishing a policy

    python3 enclave/render_compose.py --market-policy enclave/docker-compose.gpu-tdx.yml > policy.json

This fills in the software. Add the `platforms` and `gpus` that you trust. The client refuses a policy without
platforms, and on Base mainnet one without GPUs. `MarketPolicy` in `timp/market.py` describes every field.

To run the whole market on one computer, with hostile providers: `python scripts/market_simulator.py`.

## What this does not solve

- **Owners with physical access.** Published attacks on Intel TDX with memory-bus hardware can extract
  signing keys. An operator who owns the server could then fake every check above. The policy field
  `ppids` limits a buyer to known processors, for example those in named data centres. Without it, a
  buyer trusts that the operator has not tampered with the hardware.
- **Bonds are not insurance.** There is no slashing, because the contract cannot tell who caused a
  failure, and a wrong rule would let attackers destroy honest bonds. A bond only makes flooding costly.
- **A flood that outbonds everyone** can delay a new buyer's search by minutes or more. It cannot make a
  fake machine pass, and it does not affect buyers who already have a working provider.
- **GPU to workload.** The checks prove that a genuine approved GPU answered inside this machine. They
  do not prove that this GPU produced a given answer.
- **Real hardware.** Intel's and NVIDIA's signatures are simulated in the local tests. The empty-disk
  settings were checked against dstack 0.6.7 source code, not on a running machine.
- **Network floods** against one provider are absorbed by moving buyers to others, not by the protocol.
- **A dishonest blockchain connection** can hide listings or freeze them in time. Buyers should use
  their own.
- **The issuer of USDC.** It can pause the token or block the market contract. Bonds and fees then stay
  locked until it reverses that. A pause of more than 14 days can also cost a provider its listing.
- **Very small jobs.** The payment contract cannot charge less than 1 micro-USDC. A very short answer from a
  very cheap provider is refused.
- **Unsettled earnings on a failed machine.** The disk is erased at every start, so a crash of the machine
  loses the jobs that no keeper has settled.
- **Answer quality.** The checks prove which model and software ran, not that an answer is good.
