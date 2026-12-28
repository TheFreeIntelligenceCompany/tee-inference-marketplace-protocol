# User journeys and stories

Who uses the open market, what each of them needs, and which software gives it to them.
[MARKET.md](MARKET.md) describes how the market works and how it resists attacks.

**Status:** *Works* names the test that walks through the story, with simulated hardware (in `tests/` or
`contracts/test/`). *Partly* and *Missing* say what is absent. *Decision* waits for the owner. *Later* is not
worth building before launch.

| Role | Wants | Pays | Earns | Software |
| --- | --- | --- | --- | --- |
| Provider | Sell time on a GPU machine | Bond, listing fee, gas | Price of each answer | `timp market`, provider image |
| Consumer: user | Private answers for their own money | Answers, gas | | `timp`, Python SDK, Typo |
| Consumer: third party | Sell or give answers to its own users | Answers, gas | Its own markup | `timp up` behind its API, FreePi |
| Keeper | Turn finished jobs into money on the chain | Gas | What the provider agrees to pay | `python -m timp.keeper` |
| Creator | Keep the market running and earn from it | Development, hosting | Listing fee, share of each answer | Contracts, releases, policy |

## Provider

**Journey:** get a GPU machine → choose payee and prices → start the approved software → check it → post a bond
and list → buy one answer from it → run a keeper → collect earnings → renew, change price, drain and restart → leave.

| # | Story | Command | Status |
| --- | --- | --- | --- |
| P1 | I know what I need and what I can earn before I spend money: supported hardware, bond, fee, gas, prices of others. | Website (N2), `timp market list <model>` | Works: `test_numbers_and_commands`. The page shows hardware, bond, fee and prices of others. It does not estimate gas or demand |
| P2 | I start the approved software without editing measured text by hand. | `render_compose.py --market --deployment` | Partly: works, `test_record_and_policy_agree`, `test_untouched_example_and_zero_digests_fail`, but no image with the market code is released (O6) |
| P3 | I check my machine before I pay. I see the first failure, and for changed software the line that differs. | `timp market check <url>` | Partly: the command works, `test_provider_life_cycle`, `test_common_mistakes_get_a_sentence`. There is no released image and no published policy to check against (O6, O7) |
| P4 | I list without asking anyone, and see my number and expiry date. Mistakes are refused before they cost money. | `timp market register` | Partly: the command works, `test_provider_life_cycle`, `test_common_mistakes_get_a_sentence`. It needs a policy too, see P3 |
| P5 | I buy one answer from my own machine, because `check` does not prove that the model and payments work. | `timp chat --provider <url>` | Works: `test_chat_uses_the_provider_that_is_named` |
| P6 | I see what buyers see, and the state of my listing. | `timp market list`, `show <id>` | Works: `test_owner_is_warned_before_the_fee_runs_out`, `test_common_mistakes_get_a_sentence`, `test_commands_show_the_true_state_of_a_listing` |
| P7 | Buyers pay my address. Nobody can hold or redirect the money, or list my machine as theirs. | none | Works: `test_provider_is_paid_after_a_restart`, `test_copied_listing_neither_wins_nor_blocks_the_owner` |
| P8 | My finished jobs become money, by my own keeper or by one that I hire. | see Keeper | Works: `test_provider_is_paid_after_a_restart` |
| P9 | I move my earnings to my wallet, or to another address. A mistyped address is refused. | `timp market collect --to` | Works: `test_provider_is_paid_after_a_restart`, `test_money_goes_to_the_named_address` |
| P10 | I know when it is safe to restart, so that I lose no unpaid job. | `timp market drain <url> --wait`, `earnings <url>` | Works: `test_drain_wait_names_the_missing_keeper_and_the_loss`, `test_earnings_shows_money_and_does_not_drain`, `test_drain_command_waits_until_the_last_job_is_settled`, `test_provider_is_paid_after_a_restart`, `test_only_the_payee_can_drain`. Without it a restart loses unsettled jobs: `test_restart_without_drain_loses_the_unsettled_job` |
| P11 | After a restart, my keeper accepts the new keys without a hand-edited file. | `market_policy` and `payee` in `keeper.json` | Works: `test_keeper_follows_a_machine_through_a_restart`, `test_job_from_before_a_crash_is_settled_by_a_new_keeper` |
| P12 | I change my price or address. | `timp market update` | Works: `test_provider_life_cycle`, `test_update_refuses_a_machine_with_another_model`, `test_commands_show_the_true_state_of_a_listing` |
| P13 | I stay listed. I am warned before my fee runs out, and have 14 days in which nobody can remove me. Anybody can pay my renewal. | `timp market renew`, `list <model> --owner <address> --warn-days 5` in a cron job, or the alerts of the keeper | Works: `test_owner_is_warned_before_the_fee_runs_out`, `test_owner_hears_that_a_listing_ends_soon`, `test_renew_byAnyoneExtendsAtMostTwoPeriodsAhead`, `test_prune_afterExpiryByStrangerPaysOnlyProvider` |
| P14 | I leave and get my whole bond back after 7 days. A mistyped address is refused. | `exit`, `withdraw --to` | Works: `test_money_goes_to_the_named_address`, `test_bond_is_not_sent_to_a_mistyped_address` |
| P15 | A command that did nothing never says that it worked. | all | Works: `test_commands_refuse_an_address_without_a_market`, `test_failed_transaction_is_not_reported_as_done`, `test_keeper_says_why_it_settles_nothing` |
| P16 | Rivals cannot fill my server with idle connections or bury me under fake listings. | none | Partly: idle connections, `test_idle_connections_do_not_keep_buyers_out`. Fakes cannot hide me from buyers that used me before, `test_known_good_provider_survives_a_flood`. New buyers find me quickly only if I bond more than the fakes do |
| P17 | I see jobs, earnings, errors and unsettled value over time. | none | Later: provider dashboard. `drain` and `GET /v1/drain` show unsettled value, the website shows settled jobs and earnings, without errors or changes over time |
| P18 | I stop the machine for a short planned outage and lose neither money nor my place. | `drain --wait`, stop, start, `check` | Works: `test_provider_is_paid_after_a_restart`, `test_draining_machine_sends_buyers_away_without_a_bad_record`. The listing stays, and its fee keeps running. Every start downloads the model again |
| P19 | I keep my bond and earnings under a cold key, and use another key for daily work. | `timp market daily-key` | Works: `test_daily_key_works_but_cannot_take_money`, `test_stolenDailyKeyCannotTakeOrRedirectTheBond`, `test_daily_key_drains_until_the_owner_replaces_it`, `test_ownerReplacesTheDailyKeyForAllListingsAtOnce`. The daily key updates, raises, renews and drains. Listing, leaving and collecting still need the cold key |
| P20 | I run a fleet of machines. | one listing for each machine | Partly: they can share a payee key and one keeper (`test_changed_configuration_is_loaded_without_a_restart`). Each needs its own bond, fee and drain. A failure of one ranks the others lower too, because buyers remember the payee |
| P21 | I raise my bond when fakes outbid me. | `timp market raise` | Works: `test_bond_is_raised_without_leaving`, `test_raise_paysForTheAddedBondAndKeepsThePaidTime`. The fee for the added part covers at least 30 days |
| P22 | I hear in time that my software version will no longer be accepted. | none | Partly: `timp market check` in a cron job fails when a policy has dropped my version, and says which of several versions matches. Nobody announces it in advance |
| P23 | My payee key is lost or stolen. I know what I can still save, and in which order. | [MARKET.md](MARKET.md#payee-key-lost-or-stolen) | Partly: a listing cannot get another owner. A new payee needs a new listing and bond. A lost key loses the bond and the earnings |
| P24 | My hardware fails, or I move to another host. | `drain --wait`, `timp market update` | Partly: the listing moves to a new address, `test_provider_life_cycle`. Jobs on a failed machine that no keeper settled are lost |
| P25 | I switch to another model. | `timp market register`, `exit` | Partly: a listing keeps its model, `test_update_refuses_a_machine_with_another_model`. I need a new listing and a second bond for 7 days, and a policy that approves software for the model |
| P26 | I collect my money after the machine is gone. | `timp market collect` | Works: `test_money_goes_to_the_named_address`. The command does not contact the machine. It moves settled jobs only |
| P27 | I hear when buyers cannot use my machine. | alerts of the keeper | Works: keeper alerts for blocked software, a listing price that differs from the machine's, and a lost listing, `test_owner_hears_why_buyers_cannot_use_the_machine`. No alert says that the machine answers buyers with errors, or that my bond is too small for new buyers to find me |

## Consumer

### A user with their own wallet (reference client: Typo)

**Journey:** install → create or import a wallet → back it up → add USDC and a little ETH → pick a model → ask →
see answer and cost → top up → take back what is left. Typo starts `timp up`, a proxy on the user's computer
with the OpenAI interface, so checks of machines stay in one code base.

| # | Story | Software | Status |
| --- | --- | --- | --- |
| C1 | I name a model and get an answer. The client finds, checks and pays a provider. | `timp chat`, SDK, `timp up` | Works: `test_buyer_commands`, `test_buyer_uses_the_openai_interface` |
| C2 | My prompt only reaches approved software on genuine hardware, checked before anything private is sent. | client | Works: `test_changed_software_is_refused`, `test_quote_without_intel_signature_is_refused`, `test_unapproved_machine_gets_neither_money_nor_prompt` |
| C3 | I pay the listed price or less, never more than I signed for. | client | Works: `test_listed_price_must_match_machine`, `test_every_quoted_price_is_compared_with_the_listing` |
| C4 | A bad provider costs me a retry, not my money. The next request avoids it, also under another name. | client | Partly: failover works, `test_buyer_moves_on_after_failure`, `test_second_name_does_not_clear_a_bad_record`. The deposit stays locked until its deadline, and a genuine machine can still charge for a bad answer |
| C5 | One brief fault does not leave me without service. | client | Works: `test_one_brief_fault_does_not_lose_the_only_provider`, `test_restart_during_parallel_requests_counts_once`, `test_outage_at_intel_is_not_held_against_providers`, `test_outage_at_intel_during_a_request_blames_nobody`, `test_new_program_tries_a_resting_provider_when_there_is_no_other`, `test_used_provider_returns_soon_after_an_outage`, `test_faults_are_counted_once_and_forgiven_soon` |
| C6 | My own bad request does not count against providers. | client | Works: `test_a_request_that_the_model_refuses_blames_nobody` |
| C7 | I get the answer that I paid for, also when my disk is full or my connection drops. | client | Works: `test_paid_answer_survives_a_broken_history_file` |
| C8 | I take back unused deposits after their deadline, at most two hours after the deposit. | `timp reclaim` | Works: `test_buyer_gets_an_unused_deposit_back_with_reclaim` |
| C9 | I lose my computer or my wallet file, restore my key, and still find all my deposits. | `timp reclaim --from-block N` | Works: `test_deposit_comes_back_after_losing_the_wallet_file`, `test_lost_deposits_are_shown_before_they_can_return`, `test_deposit_wrongly_marked_as_closed_can_be_found_again`. It needs `--from-block` |
| C10 | Unused deposits come back without my doing anything. | `timp up` | Works: `test_proxy_takes_deposits_back_by_itself`, `test_automatic_reclaim_does_not_disturb_requests`. Amounts below 0.01 USD wait for `timp reclaim` |
| C11 | I set a limit per day. When it is reached I am told, and tomorrow it works again. | client | Works: `test_refusal_by_the_daily_limit_costs_no_deposit`, `test_daily_limit_counts_the_last_24_hours`, `test_two_processes_cannot_exceed_the_daily_limit`. It counts the last 24 hours, not calendar days |
| C12 | I use my own rules: minimum bond, accepted software and hardware in a policy file, and a price cap. | policy file, `TIMP_MAX_PRICE_PER_1M_USD` | Works: `test_processor_allowlist`, `test_expired_departed_and_small_listings_are_not_used`, `test_named_provider_needs_the_bond_of_the_policy`, `test_buyer_learns_why_there_is_no_provider`. The price cap is an environment variable, not a policy field |
| C13 | I see balance, locked deposits, spending, and the cost of each answer. | `timp status`, Typo footer | Partly: `status` shows deposits, also expired ones and those in earlier contracts, `test_status_shows_expired_deposits`, `test_money_in_an_earlier_payment_contract_is_shown_and_reclaimed`. `timp chat` prints the cost. A live answer names its cost in the last event, `test_live_proxy_names_the_job_first_and_the_cost_last`. Typo does not show it |
| C14 | I create, back up and import a wallet in the app. My agent's tools cannot read the key. | Typo | Planned in Typo |
| C15 | The app starts the proxy itself, with one port and one token. | Typo | Missing in Typo: ports 8787 and 18799 and the default token do not match |
| C16 | I read a long answer while it is written, and can stop it. | client, provider | Works: `test_answer_is_read_while_it_is_written`, `test_model_stops_when_the_buyer_stops`, `test_model_stops_when_the_program_behind_the_proxy_stops`, `test_text_that_was_not_signed_never_looks_complete`. The signature is checked at the end. `/v1/responses` and sealed prompts still get the whole answer at once, `test_sealed_request_is_answered_in_one_piece` |
| C17 | A coding agent gets long answers. If one is cut off, it is told so. | provider | Partly: at most about 4,000 tokens or 32 KB per answer. A cut answer says so, `test_large_token_limits_work_and_a_cut_answer_says_so`, `test_answer_that_is_too_long_to_deliver_is_cut_and_paid`, `test_live_answer_that_is_too_long_to_deliver_is_cut_and_paid` |
| C18 | My answers stay secret for ever. | reader key | Partly: every settled answer is published on the chain, encrypted, and can never be deleted. Whoever gets my reader key can open all of them |
| C19 | Somebody who copies my files does not read my answers. | client | Missing: `wallet.db` keeps answers as plain text, so that a retry can return them. Only file permissions protect it |
| C20 | I get the policy, and I know when it changes. | a file from its publisher | Missing: the package contains no policy, none is published, and nothing announces a new one |
| C21 | Software that I use is blocked. I know what to do. | `timp market check --all`, a new policy file | Partly: the client pays nothing to blocked software and says why, `test_new_client_pays_nothing_to_blocked_software`, and uses another version if the policy has one, `test_running_client_leaves_blocked_software_and_uses_the_other_version`. I have to get the new file myself |
| C22 | I see prices before I put money in. | `timp market list`, `timp models`, website | Works: `test_commands_show_the_true_state_of_a_listing`, `test_numbers_and_commands`. Listed prices are not checked |
| C23 | I stop using one provider. | none | Missing: no command or policy field excludes a provider. `--provider` chooses one for `timp chat` |
| C24 | My key has leaked. I move my money to a new one. | `timp withdraw`, `timp reclaim` | Partly: [the steps](MARKET.md#a-buyers-key-has-leaked) use these commands, `test_dry_run_sends_nothing_and_withdraw_sends_all`. Open deposits return to the old address only, where the thief can move them too. `timp` does not move ETH |
| C25 | I stop buying, take my money and erase the local history. | `timp reclaim`, `export`, `withdraw` | Partly: [the steps](MARKET.md#leaving-as-a-buyer). No command erases the history; I delete the files |
| C26 | My agent buys answers through MCP. | `timp mcp` | Partly: tools for chat, models, status and reclaim, `test_mcp_server_and_serve_stdio_e2e`. No test uses it with the market |

### A third party that pays for its users (reference buyer: the FreePi API)

**Journey:** fund one wallet → run one `timp up` behind the API → set limits → users pay in credits, dollars or not
at all → the API pays USDC per answer → match chain, proxy and own accounts → alerts → return unused deposits.

Two modes. **Blind:** the user's program checks the machine and encrypts to it, and the third party only pays.
**Trusted:** the third party sends the prompt and can read it. The contract always sees the third party as buyer.

| # | Story | Software | Status |
| --- | --- | --- | --- |
| T1 | I pay for my users from one wallet, with many requests at once. | `timp up` | Works: `test_parallel_requests_share_the_budget_without_false_refusals`, `test_two_programs_with_one_wallet_file_fund_one_at_a_time`, `test_two_processes_cannot_exceed_the_daily_limit`. All processes must use the same wallet file |
| T2 | My users' prompts stay hidden from me, and their program can prove it. | user's client + `timp up` | Partly: works for one fixed machine in FreePi. In the market, naming the machine is not enough: the user's own program must do the whole policy check on the machine that it seals to |
| T3 | My users do not have to trust me about which machines are genuine. | user's client | Missing: the FreePi client takes the approved values from FreePi. It needs a published policy that does not come from FreePi (O7) |
| T4 | I know what each answer cost and for which user, and bill from that. | headers of `timp up` | Partly: `timp up` sends `x-timp-charge`, `x-timp-job` and `x-timp-channel`, and a live answer names its cost in the last event, `test_streamed_answer_names_its_cost`, `test_live_proxy_names_the_job_first_and_the_cost_last`. FreePi ignores them |
| T5 | A retry after a lost connection does not pay twice. | `Idempotency-Key` | Partly: `timp up` does this, `test_retry_with_the_same_key_is_not_paid_twice`, `test_retry_after_a_lost_connection_gives_the_same_answer_for_one_payment`, and without a key it asks programs not to repeat a request that may be paid, `test_request_that_may_be_paid_is_not_repeated_automatically`. FreePi does not send the key. The key is shared by everybody who uses that wallet, so it needs a prefix for each user. Otherwise one user can get the stored answer of another, or a conflict |
| T6 | I cap spending per day and the sum that is locked at any time. | `timp up` | Works: `test_two_processes_cannot_exceed_the_daily_limit`, `test_budget_counts_only_money_that_is_locked_now` |
| T7 | Unused deposits return by themselves. | `timp up` | Works: `test_proxy_takes_deposits_back_by_itself` |
| T8 | I am warned about low USDC, low ETH, no provider and failed answers. | `TIMP_ALERT_WEBHOOK_URL`, `/healthz` of `timp up` | Partly: alerts for low USDC, low ETH, no provider and a blockchain node that is down, `test_owner_of_a_proxy_hears_about_money_and_missing_providers`, `test_proxy_owner_hears_about_a_node_that_is_down`. A machine that passes the check but gives no answers causes no alert. A provider that is down gives 502, `test_provider_that_is_down_is_not_an_error_of_the_proxy` |
| T9 | My books match the chain every day. | export | Works: `test_export_lists_every_job_and_its_settlement` |
| T10 | If the private route fails, my API says so. It never sends the prompt elsewhere in plain text. | FreePi | Done in FreePi, which has its own tests: that route has one step and no fallback |

## Keeper

A keeper reads finished jobs from a provider's outbox and submits them to the payment contract. It sees
encrypted answers, token counts and buyer addresses, never prompts. It cannot redirect money. It pays gas.

**Journey, own keeper:** make a key with some ETH → write the payee and a policy file into `keeper.json` → run it
all the time → watch it. **Journey, business:** agree a price with a provider → get its outbox token → add it →
settle → send an invoice.

| # | Story | Software | Status |
| --- | --- | --- | --- |
| K1 | I settle the jobs of a provider that gives me its outbox token. The contract needs no permission. | `timp.keeper` | Works: `test_provider_is_paid_after_a_restart`, `test_keeper_command_keeps_running_and_says_what_it_does` |
| K2 | I serve many providers with one keeper. | `--providers-config`, also in Docker | Works: `test_changed_configuration_is_loaded_without_a_restart`, `test_container_serves_many_providers_and_follows_a_restart`, `test_container_with_one_fixed_provider_needs_no_change`. No image is published, so you build it |
| K3 | If I am down for an hour, nobody loses money. | client, keeper | Partly: holds for jobs of this client when the buyer's budget and balance allow a new channel. Such a job has an authorization of at least one hour, `test_keeper_outage_of_an_hour_loses_nothing`, `test_old_channel_is_replaced_at_half_of_its_life`. A buyer who cannot open a new channel uses the old one until 7.5 minutes before its end, and other software can sign one that lasts only 420 seconds. See "Short authorizations" in [MARKET.md](MARKET.md#what-this-does-not-solve) |
| K4 | I wait and settle several jobs together when that saves gas. | `--min-batch-size` | Works: `test_min_batch_size_holds_until_threshold_met`, `test_hold_rules_end_long_before_the_deadline`. A hold ends after 15 minutes unless `--max-batch-wait-seconds` says otherwise, and at once when the provider drains. That word counts for 30 minutes in 6 hours, `test_word_draining_lifts_the_gas_rules_for_a_limited_time` |
| K5 | I wait with jobs that cost more gas than they are worth. | `--max-gas-to-value-ratio` | Works: `test_max_gas_to_value_ratio_defers_unprofitable_batch`, `test_hold_rules_end_long_before_the_deadline`. It only delays them: after the hold they are settled at a loss. It needs `--eth-usd-price`, `test_keeper_refuses_a_gas_rule_that_would_do_nothing`. `--max-gas-per-provider-per-day` caps what one provider can cost, `test_daily_gas_limit_of_a_provider_survives_a_restart` |
| K6 | A crash in the middle of a transaction neither pays twice nor loses a job. | keeper state file | Works: `test_wal_persisted_before_send_raw_transaction_and_survives_crash`, `test_ambiguous_send_timeout_and_failed_nonce_lookup_retain_intent`, `test_nonce_gap_is_filled_after_the_stuck_time` |
| K7 | Another keeper that settles the same job costs me little. | keeper | Works: `test_second_keeper_sends_nothing_for_a_paid_job`. A tie costs gas |
| K8 | A provider that restarts does not need me to edit a file and restart. | `--providers-config`, also in Docker | Works: `test_keeper_follows_a_machine_through_a_restart`, `test_container_serves_many_providers_and_follows_a_restart`, `test_changed_configuration_is_loaded_without_a_restart`, `test_token_is_sent_only_to_a_verified_machine` |
| K9 | I am warned about low gas, a fee cap that stops me, old jobs and expired jobs. | `TIMP_ALERT_WEBHOOK_URL`, and in Docker `/healthz` and `/api/status` | Works: `test_owner_hears_about_low_gas`, `test_owner_hears_about_a_fee_limit_that_stops_settlement`, `test_owner_hears_about_jobs_that_are_close_to_their_end_or_lost`, `test_owner_hears_about_a_provider_that_stays_away`, `test_owner_hears_when_every_cycle_fails`, `test_alert_reaches_a_webhook_that_was_down`, `test_hung_cycle_is_reported_once`, `test_healthz_fails_when_no_cycle_ends`. A keeper that is not running sends nothing. Jobs that ended while it was down are not reported |
| K10 | I am paid for my work. | agreement with the provider | Partly: the agreement is outside the protocol. The keeper keeps a ledger for the bill, `test_ledger_adds_up`, `test_statement_for_a_period` |
| K11 | A provider can take away my access without cutting off its other keepers. | `timp market revoke-token` | Works: up to 16 tokens for each machine, `test_one_keeper_token_can_be_revoked`. A token cannot drain the machine |
| K12 | I serve the old and the new payment contract while providers change over. | two `timp.keeper` processes | Partly: one process serves one contract. [Run two](MARKET.md#two-payment-contracts). No test walks through it |
| K13 | I hand my providers to another keeper, or I stop. | [MARKET.md](MARKET.md#moving-or-stopping-a-keeper), `--once`, `--statement` | Partly: two keepers do not disturb each other, `test_second_keeper_sends_nothing_for_a_paid_job`, and the ledger gives the bill, `test_statement_for_a_period`. No test walks through the whole handover |

## Creator

| # | Story | Status |
| --- | --- | --- |
| O1 | I earn a listing fee, set at deployment, up to 10% of the bond per 30 days. It goes to an address that I choose, and anyone can trigger the payment. | Works: `test_reentrancy_sweepTwicePaysOnce`, `testFuzz_feeFor_isCeilAndAtMostBond`, `test_constructor_rejectsBadConfig`, `test_renew_costsTheFeeForItsOwnBond` (Solidity) |
| O2 | I can compute my income from public data. | Works: `timp/indexer.py` and the website, `test_the_document_has_exact_numbers`, `test_an_answer_fee_is_counted_once`, `test_numbers_and_commands` |
| O3 | I earn a share of every answer, at most 5%, fixed at deployment. | Works: `MarketChannel`, `test_feeIsSplitFromTheProvidersPart`, `test_constructorRefusesABadFee`, `invariant_conservationOfFundsWithFee` |
| O4 | I can release a new contract version without taking anyone's money or trust. | Decided: new contracts and new servers next to the old ones, see "New versions" |
| O5 | Clients, providers and keepers learn about a new version, and both versions work during the change. | Decided: a new policy file names the new addresses. Nothing announces it on the chain |
| O6 | I release provider images, and anyone can rebuild them and compare. | Partly: images exist for the fixed provider. None with the market code is released |
| O7 | I publish a policy. A new image is accepted next to the old one until providers have moved. | Partly: a policy can hold several versions of a model, `test_policy_can_accept_an_old_and_a_new_image`. The package contains no policy yet, and none is published. Policies are not signed (O10) |
| O8 | If software that I approved is broken, I can withdraw approval quickly. | Works on a local chain: a Safe adds the software to `SoftwareBlocklist`, and running clients stop using it within about a minute, `test_running_client_leaves_blocked_software_and_uses_the_other_version`, `test_software_blocked_during_a_request_moves_it_to_another_provider`. It cannot approve software or move money |
| O9 | I deploy the market with one checked command, first on a test network. | [LAUNCH.md](LAUNCH.md) has every step. Works on a local chain: `scripts/deploy_market.sh`, `test_all_contracts_are_deployed_and_recorded`, `test_deployment_stops_before_it_sends_anything` |
| O10 | The key that signs releases and policies cannot be misused by one person, and survives loss and theft. | Decided: there is no such key. Whoever publishes the policy file that a buyer uses decides which software that buyer trusts. The Safe can only block software (O8) |
| O11 | I can stop the market in an emergency. | Not possible, by design: neither `ProviderMarket` nor `MarketChannel` has an owner or a pause. I can only block approved software (O8), which stops new work on it. If every approved entry is blocked, clients buy nothing |
| O12 | I hear when no provider passes the checks. | `timp market check --all MODEL` in a cron job | Partly: the command exits with an error, `test_check_all_gives_one_line_for_each_machine`. Nothing runs it or alerts me unless I set that up |
| O13 | I retire a market. | [INCIDENT.md](INCIDENT.md#retiring-a-market) | Partly: no contract has a switch. I announce it, providers leave, and I can block the software |
| O14 | The keys of the Safe are stolen, and I get the market back. | [INCIDENT.md](INCIDENT.md#if-a-key-of-the-safe-is-stolen) | Partly: a new blocklist and a new policy replace the blocklist Safe. No script or test does it. The Safe that receives the fees cannot be replaced |

### Income from use (O3)

The recipient of both fees is a Safe multi-signature wallet, created at deployment.

`MarketChannel` is `DeliveryChannel` with a share for the creator. `settle` credits the provider with the charge
minus the share, and the creator with the share, rounded down. Share and recipient are fixed at deployment. The
buyer still pays exactly the signed amount. A modified client or provider cannot skip the share inside the
contract. The contract cannot stop somebody from deploying a copy without a share. What keeps users is the policy,
the releases and the list of providers.

### New versions (O4, O5)

There is no upgrade system. The one thing that can change remotely is that approved software gets blocked (O8). No contract is upgradeable: buyers and providers trust the contracts because nobody can
change them, and an upgrade key could take every deposit. A new version is a new set of contracts, new servers and
a new policy file that names their addresses, with a new client version if the code changed.

- The old version keeps working for everybody who has not moved. Old deposits return after their deadline, at most
  two hours after the last one, and keepers finish the old jobs.
- A provider registers in the new market at once. Its old bond waits 7 days after `exit`, so it needs both bonds for
  that week.

## Visitor

Somebody who has not bought or sold yet.

| # | Story | Software | Status |
| --- | --- | --- | --- |
| V1 | I see whether it works right now. | none | Missing: a system page is designed, not built. The website shows listings and settled jobs, and says when its data is old |
| V2 | I check the privacy claims myself. | the source, `timp market check` | Partly: the code is open, and the check of a machine is the buyer's own, `test_changed_software_is_refused`. It needs a machine and a policy, and none is published. Tests use simulated hardware |

## Software around the market

| # | Software | Needed for | Status |
| --- | --- | --- | --- |
| N1 | **Indexer.** `timp/indexer.py` reads the events of both contracts: listings, bonds, settled amounts, fees. Anyone can run it, and no client depends on it. See [INDEXER.md](INDEXER.md). | N2, N4, O2 | Works: `test_long_failures_alert_once_and_so_does_recovery`, `test_the_document_has_exact_numbers`, `test_continuing_equals_indexing_from_scratch` |
| N2 | **Website.** For providers: requirements, current prices, my listing and earnings. For users: models, prices, how to start. | P1 | Works, not hosted: `website/`, see [INDEXER.md](INDEXER.md#website). `test_hostile_text_stays_text`, `test_numbers_and_commands`, `test_states` |
| N3 | **Alerts** for expiry of a listing, unsettled jobs, low gas and low balance. One webhook, see "Alerts" in [MARKET.md](MARKET.md). | P13, K9, T8 | Works: `test_problem_is_told_once_an_hour_and_when_it_is_over`, `test_slow_webhook_delays_nobody_and_gets_no_copies`, `test_restart_neither_repeats_an_alert_nor_forgets_its_end`, and the tests of K9, T8 and P13 |
| N4 | **Analytics** for the creator: income, active providers, volume, new and returning wallets. Public data only, never prompts. | O2 | Works, not hosted: part of the website, `test_numbers_and_commands` |
| N5 | **Prober.** Regularly runs `timp market check` and buys a small answer from every listing. Publishes uptime, speed and the result of the check. | N6 | Later. `timp market check` is free and anybody can run it |
| N6 | **Reputation.** Each client keeps its own record of failures, which nobody can fake. A public score may only use what costs something to fake: probe results, bond, age of the listing. Volume, number of jobs and number of buyers do not count: a provider can buy from itself for little more than gas. | C4 | Partly: the private record works, `test_second_name_does_not_clear_a_bad_record`. Later: a public score |
| N7 | **Faucet and test market**, so that every journey can be walked without real money. | all | Partly: faucet exists, market is not deployed |
