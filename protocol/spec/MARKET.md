# Open provider market

Any operator can list a machine, and any buyer can use it, without anyone's approval. Listing is
open; **trust is not granted by listing**. Each buyer's client checks the machine itself before it
sends money or a prompt.

Status: beta, deployed on Base mainnet. [`website/policy.json`](../website/policy.json) names the contracts and the approved software.

## Parts

| Part | Where | Job |
| --- | --- | --- |
| `ProviderMarket` contract | `contracts/src/ProviderMarket.sol` | Holds listings, bonds and listing fees. No owner, no pause, no upgrade, no slashing. |
| `MarketChannel` contract | `contracts/src/MarketChannel.sol` | Holds buyer deposits and pays providers. It is `DeliveryChannel`, which is live on Base, plus a share of each answer for the creator: at most 5%, fixed at deployment, rounded down, taken from the provider's part. The market never touches this money. |
| Market client | `timp/market.py` | Reads listings, picks which to contact, checks the machine, ranks by price. |
| `SoftwareBlocklist` contract | `contracts/src/SoftwareBlocklist.sol` | Names approved software that clients must stop using. Its owner, a Safe, can only add to it. It holds no money and approves nothing. |
| Buyer client | `timp/client.py` | Existing payment and inference code, fed by the market client. |
| Provider | `timp/provider.py`, `timp/enclave.py` | Existing provider, plus "Changes inside the machine". |
| Keeper | `timp/keeper.py` | Turns finished jobs into payments. Anyone can run one. |
| Indexer | `timp/indexer.py` | Writes listings, volume and fees into one JSON file, see [INDEXER.md](INDEXER.md). No client depends on it. |
| Policy file | supplied to each buyer | Which software, hardware platforms and GPUs this buyer accepts. |

The policy file is what replaces a gatekeeper. Anyone can publish one, and a buyer can edit it. None is
published yet, because the market software has no released image. A provider that runs published software needs nobody's permission to satisfy it.

## User stories

[STORIES.md](STORIES.md) lists what providers, consumers, keepers and the creator can do, and the test of each.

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
   other machine passes, the client tries one that worked before again. A machine that restarted or answers
   `draining` is left without a waiting time. After two faults in a row, every second request goes to a provider
   that worked before.
7. Check known providers again every 5 minutes, and search the whole market again every hour. Both run in
   the background while the buyer has a working provider. A new program tries known providers first.

A payment authorization lasts two hours, and never longer than its channel. A channel lives for two hours, and
the client opens a new one after half of that, so the keeper has at least one hour for every normal job. Only a
buyer whose budget or balance is too small for a new channel goes on with the old one, until 7.5 minutes before
its end.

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
| P6d | Write `draining` into an answer on the network, to drive buyers away from a rival | It counts exactly like a restart: no waiting time, and the machine is used again at once | `test_draining_answer_after_the_authorization_counts_as_a_restart` |
| P6e | Show other text than the signed one, or end a live answer without a signature | Only text that is compared later is shown. The finish reason comes from the signed statement. Otherwise the stream ends with an error that counts against the provider | `test_text_that_was_not_signed_never_looks_complete`, `test_fields_that_nobody_checks_are_not_passed_on` |
| P6f | Send a live answer that never ends | One time limit for the whole answer | `test_answer_that_never_ends_is_cut_off` |
| P6c | Give approved software a dishonest blockchain connection, so that it refuses paid work | Such refusals count against the provider | `test_buyer_moves_on_after_failure` |
| P7 | Pass the GPU check with an unprotected GPU | NVIDIA evidence is verified by the buyer. Required on Base mainnet | `test_mainnet_policy_requires_gpu_check` |
| P8 | Hide something in the configuration document, such as duplicate JSON keys or an extra start-up script | Duplicate keys are refused and every field must equal the approved value | `test_changed_software_is_refused` |

### Attacks on other providers

| # | Attack | Defence | Test |
| --- | --- | --- | --- |
| R1 | List a rival's URL under my name to collect its earnings | The machine's own payee must equal the listing owner | `test_copied_listing_neither_wins_nor_blocks_the_owner` |
| R2 | Copy a rival's URL so buyers mark that machine as bad | Each machine is contacted once and compared with every listing for it. Only the copy fails, also when it names another model | same test, `test_unmatched_listing_is_not_held_against_the_machine` |
| R3 | Fill the list with fakes so rivals are never contacted | Largest bonds first, a random share for others, a running fee, and providers that worked before go first. The fee recurs only if someone removes expired listings. See the measurements above | `test_many_small_fakes_cannot_hide_a_larger_bond`, `test_newcomers_are_reached_in_proportion_to_their_bond`, `test_known_good_provider_survives_a_flood`, `test_names_for_a_genuine_machine_are_not_contacted_in_every_search` |
| R4 | Send junk check requests until a rival refuses new buyers | Buyers all use the same recent block hash as their challenge, so one report serves everyone and does not count against the limit. The provider makes the next one before it is needed. While one is made, only 16 requests may wait for it | `test_junk_challenges_do_not_block_buyers`, `test_buyer_and_provider_may_be_some_blocks_apart`, `test_next_report_is_ready_before_buyers_ask`, `test_waiting_for_a_slow_report_uses_only_some_slots` |
| R4b | Open idle connections until a rival has no free slot | A nearly full server drops its oldest connection that carries no paid work | `test_idle_connections_do_not_keep_buyers_out`, `test_full_server_never_drops_paid_work` |
| R4c | Send requests for work with unknown channels, which cost the attacker nothing | One question to the blockchain node refuses them, and at most 16 are examined at once | `test_unknown_channel_does_not_refresh_the_anchor`, `test_unverified_requests_use_only_some_slots` |
| R5 | Point listings at a victim's website to flood it | One short contact per name and port, then failed ones are left alone. Someone who lists many names for one victim causes up to 1,000 small requests per new buyer | `test_one_probe_per_address` |
| R6 | Stop a rival's machine with a false drain command, or with its keeper's token | Only a signature of the payee, or of its daily key, over the present meter key drains. Keys change at every start, so an old signature is worthless | `test_only_the_payee_can_drain` |
| R7 | Pose as a rival's machine to its keeper, to get the outbox token | The keeper sends the token only to a pinned TLS key, or to a machine that passed the policy with the expected payee | `test_token_is_sent_only_to_a_verified_machine` |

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
| C7 | Avoid the fee by listing with a small bond and raising it later | A raise pays for the added part for all the time that is paid ahead, and for 30 days at least, as a new listing does. It never changes the paid time | `testFuzz_raise_neverAvoidsTheFee`, `test_raise_justBeforeExpiryCostsAWholePeriod` |
| C8 | Take the bond or the earnings with a stolen daily key | The daily key can only update, raise and drain. It cannot exit, withdraw, collect, change the owner or name another daily key for it. See [Two keys](#two-keys) | `test_stolenDailyKeyCannotTakeOrRedirectTheBond`, `test_daily_key_works_but_cannot_take_money` |
| C9 | Renew a listing just before its owner raises the bond, so that the raise costs up to twice as much | The caller of `raise` gives the highest fee that it accepts | `test_raise_strangersRenewalCannotRaiseTheFeeUnnoticed`, `test_renewal_by_a_stranger_during_a_raise_costs_nothing` |

### Attacks by buyers

| # | Attack | Defence |
| --- | --- | --- |
| U1 | Ask for work and not pay | The provider starts only after a signed, funded authorization that outlasts the longest answer. Anyone can settle it. Test: `test_authorization_that_ends_during_the_answer_is_refused_before_the_work` |
| U1b | Ask for an answer that is too long to deliver, so that the work is done but cannot be charged | The answer is cut to 32 KB and charged. A request ID that would not fit is refused before the work. Tests: `test_answer_that_is_too_long_to_deliver_is_cut_and_paid`, `test_request_id_cannot_make_the_answer_undeliverable` |
| U1c | Read a live answer and disconnect before the end | The provider signs and charges what the model wrote until then, with exact counts from the model server. Tests: `test_model_stops_when_the_buyer_stops`, `test_retry_after_a_lost_connection_gives_the_same_answer_for_one_payment` |
| U1d | Ask for a live answer that is too long to deliver | It is cut before it no longer fits, and charged. Test: `test_live_answer_that_is_too_long_to_deliver_is_cut_and_paid` |
| U1e | Keep a live answer open for hours | The provider ends it after the time limit of the model server. Test: `test_slow_answer_ends_signed_and_in_time` |
| U2 | Many tiny jobs that cost more to settle than they earn | The buyer pays per job too, claims settle up to 16 at a time, and the keeper can hold uneconomic batches |
| U3 | Hold connections open | Existing handshake, header and total time limits, and a connection cap |

## Changes inside the machine

These ship in the provider image, so a market launch needs a new image build.

- **New keys at each start.** Every machine makes its meter and TLS keys in memory (`TIMP_EPHEMERAL_KEYS: "1"`
  in every compose file). Keys derived by dstack belong to the *app*, which its owner can later point at
  different software. A restart therefore changes the machine's identity: buyers re-check it and open a new
  channel, and old deposits return at their deadline. Unsettled jobs still settle, and stored answers can
  still be fetched over the old channel.
- **Hardware proof** (`timp.attest.v2`). The quote's report data is
  `sha256("timp.attest.v2\0" || meter address (20) || TLS SPKI hash (32) || E2EE public key (32) || nonce)`,
  followed by 32 zero bytes. A signer without TLS uses 32 zero bytes for the TLS hash. A buyer recomputes it
  from the values in the report and its own nonce, and trusts those keys only if the quote holds the result.
- **Sealed messages** (`TIMP-E2EE-v2:`). Every sealed object names its `type` (`request`, `response` or
  `chunk`) and every answer repeats the request's `rid`. A sealed stream ends with a chunk that says
  `"final": true`, the finish reason and the number of chunks. All chunks of one answer carry the same
  random `aid`, and a client refuses a chunk with another one. Tools of a sealed request come only from the
  sealed part, and the payer is told no more than that the model server could not answer. The payer is not
  told which tools they are: the job ID and the execution evidence carry the settings of the payer's own
  request, the finish reason outside the box is `stop` where the one inside is `tool_calls`, and an invalid
  setting inside the box gets the same error as a box that cannot be opened. With strict settings the model
  server gets the settings of the sealed part.
  `timp up` answers a sealed streaming request in one piece: one delta holds the whole sealed `response`,
  because the payer cannot compare sealed chunks with the signed answer. Clients must accept that form.
- **Text only.** Images, video, audio and files are refused before any money is held. Of each message only
  `role`, `content`, `name`, `tool_calls`, `tool_call_id` and the reasoning fields reach the model server.
- **Time limit.** A request that takes longer than the time limit of the model server ends there, and what
  the model wrote is signed and charged with finish reason `length`, streaming or not. A request that gets
  no first token in time is not charged. One channel may therefore have at most about 1,000,000 estimated
  prompt tokens (one per byte) running at once; one request is admitted whatever its size. More gets 429.
- **Usage is checked at start.** If cached or reasoning tokens have another price, the machine sends a test
  prompt twice and does not start unless the model server reports them.
- **Shared challenge.** The report for the current block-hash challenge is made once and reused.
- The report includes the configuration document, so that buyers can compare it with the signed log.
- **Drain.** `POST /v1/drain`, signed by the payee or its daily key (EIP-191, text `TIMP drain <meter address>`), ends new quotes
  and new jobs with 503 `draining` until the next start. Running requests end normally, stored answers can still
  be fetched, and attestation goes on. `GET /v1/drain`, with `Authorization: TIMP-Drain <signature>` or the outbox
  token, reports running requests, unsettled jobs with their amount, and `safe_to_stop`.
- **Some settings come from a file** (`/run/timp-operator.json`): the RPC URL, the outbox token and, optionally, the
  address of the market contract, where the machine looks up the payee's daily key.

A market machine must start empty. dstack measures the configuration but not the data disk, and Docker
restarts containers that it finds on that disk. The approved configuration therefore sets
`requirements.ephemeral_data_disk` and `key_provider: "none"`, and needs dstack 0.6.3 or later. It has
three costs: every start downloads the images and the model again, there are no encrypted variables,
and there is no dstack gateway, so the operator publishes port 8788 directly.

A policy can also approve machines of a host with a key service, such as Phala Cloud. Then `key_provider` is `"kms"`,
and the policy names the service in `key_provider_id`. The disk is still erased at every start, the only encrypted
variables are the RPC URL, the outbox token and the Hugging Face token, and a launch script is refused. The key service
gives one disk key to all software that the app's owner approves. Whoever has that key and also controls the host could
change the disk of a running machine. The policy must therefore list the host's processors in `ppids`, and the buyer
trusts that host and its key service. `TIMP_MARKET_ADDRESS` cannot be set there, so only the payee's own key drains it.

## Running a provider

The provider image is set up for one NVIDIA H200 and the model `Jaython/Qwen4-35B-A3B-FP8-Uncensored`. No image and no
policy are published yet. A release publishes four things together: the policy, the record of the contracts
(`deployment.json`), the image digests, and the commit of this repository. Check out that commit before step 1, because
the machine's configuration must match the policy to the letter.

You need a released provider image that contains the market code. The digests in
`enclave/base-mainnet.env` are older and do not. `timp key new FILE` makes a key and prints its address.

1. Copy `enclave/market.env.example` to `my-provider.env`. Write the digests and labels of the release that the policy
   approves, your payee (`TIMP_PROVIDER_ADDRESS`, with `0x`) and your prices (`TIMP_RATES`, four numbers without
   spaces, in micro-USDC for a million tokens). Buyers accept no other change. `deployment.json` is the record of the
   market's contracts. Then write the machine's configuration:

       set -a; . ./my-provider.env; set +a
       python3 enclave/render_compose.py --market --deployment deployment.json \
         enclave/docker-compose.gpu-tdx.yml > app-compose.json

   It also prints your prices in USDC. Read them before you go on.
2. Start the machine with that file and with a dstack user config that holds
   `{"TIMP_RPC_URL": "...", "TIMP_OUTBOX_TOKEN": "...", "TIMP_MARKET_ADDRESS": "0x..."}`. The token is a secret that you
   make, for example with `openssl rand -hex 32`. Without the market address, only the payee's own key can drain the
   machine. On your own dstack host (0.6.3 or later), with the name of its image and the slot of the GPU from `lsgpu`:

       ./vmm-cli.py deploy --name timp-provider --image dstack-0.6.7 --compose app-compose.json \
         --user-config user-config.json --vcpu 16 --memory 128G --disk 200G \
         --gpu SLOT --port tcp:0.0.0.0:8788:8788

   `./vmm-cli.py logs VM_ID -f` shows the start. The model is downloaded at every start. `stop VM_ID` and `start VM_ID`
   restart the machine, and `update VM_ID --compose app-compose.json` gives it a new configuration while it is stopped.
   Its address is `https://YOUR_HOST:8788`. The sizes are a starting point, not a measurement. Hosting that adds a gateway
   or encrypted variables needs a policy that approves that host, as in "On Phala Cloud".
3. Check, buy one answer, and only then list. A policy that names the market and the contract replaces two variables:

       export TIMP_RPC_URL=... TIMP_MARKET_ADDRESS=0x... TIMP_MARKET_POLICY=policy.json
       export TIMP_CONTRACT_ADDRESS=0x...
       timp market check https://host:8788
       timp chat --provider https://host:8788 --unlisted --model MODEL --private-key-file buyer-key "hello"
       timp market register https://host:8788 --bond 100 --private-key-file key --dry-run
       timp market register https://host:8788 --bond 100 --private-key-file key

`timp market mine --owner 0xYourPayee` later shows all your listings and what to do next for each.

### On Phala Cloud

Phala Cloud adds its own key service and gateway, so it needs a policy that approves them. Render the plain compose
file, without `--market`, and put `TIMP_RPC_URL`, `TIMP_OUTBOX_TOKEN` and `HF_TOKEN` into `secrets.env`.
`my-provider.env` is the file of step 1 above. Check that it has no zero digests and your own prices:

    set -a; . ./my-provider.env; set +a
    TIMP_CHAIN_ID=8453 TIMP_CONTRACT_ADDRESS=0x... \
      python3 enclave/render_compose.py enclave/docker-compose.gpu-tdx.yml > compose.phala.yml

Phala's command line cannot create a GPU machine. Order it on the page **Confidential GPU → Launch**, with Phala's own
"Custom" template unchanged, SSH access off and no secrets. Wait until it runs, then put your file, your secrets and the
settings that the policy requires on it:

    phala deploy --cvm-id NAME --compose compose.phala.yml --env secrets.env \
      --ephemeral-data-disk --confirm-data-wipe --no-pre-launch-script \
      --platform dstack-tdx --no-public-logs --no-public-sysinfo --public-tcbinfo
    phala cvms start NAME
    phala cvms attestation NAME --json > attestation.json

The update can leave the machine stopped; if it runs already, skip `start`. The machine downloads and loads the model at
every start, which took 14 to 22 minutes on an H200 with the 35B model. If `phala cvms get NAME` reports `error`, read
`phala logs --cvm-id NAME --serial` and run `phala cvms restart NAME`. The author of the policy makes it from that output, with
`--market-policy --hosted attestation.json --deployment RECORD.json` and the same variables as above, and adds `platforms`, `gpus` and `ppids`. The machine's
address is `https://APP_ID-8788s.GATEWAY`. The `s` makes the gateway pass TLS through to the machine.

### Getting paid

A finished job is money only after a keeper has settled it, and before its payment authorization ends (at most
two hours). Write `keeper.json`:

    {"https://host:8788": {
      "outbox_token": "...",
      "market_policy": "policy.json",
      "payee": "0xYourPayee"}}

The keeper then checks the machine itself, at its own start and when the machine shows another TLS key, at most
once a minute. It sends the token only to a machine that passed the policy and names this payee. The path of the
policy is relative to `keeper.json`. A key that the keeper does not know is an error, which names the closest known key. The keeper needs the extra `dcap`, and `nvattest` if the policy has GPUs.

A machine that no market policy can approve, for example one with a key service or encrypted variables, is followed by
its own measurements. Give `measurements` (`mrtd`, `rtmr0`, `rtmr1`, `rtmr2`, `rtmr3`, each one value or a list) in
place of `market_policy`, next to `payee`. The keeper then has Intel verify the machine against them, at the same
times as above. Such a machine cannot be listed.

Or an entry can hold fixed values from `timp market check`:
`"tls_spki_sha256": "TLS key", "allowed_identities": [["0xYourPayee", "0xMeter"]]`. They change at every restart.

Run the keeper all the time, with its own key that holds some ETH for gas. A job that
is not settled when its authorization ends is never paid. That is normally after an hour or more, and after 7 minutes at the
least. `--once` runs one cycle, for tests and for a last settlement. It sends no alerts, so do not use it on a schedule.

    export TIMP_RPC_URL=... TIMP_CONTRACT_ADDRESS=0x... TIMP_KEEPER_PRIVATE_KEY=...
    python -m timp.keeper --providers-config keeper.json --tx-state-path keeper-tx.json

It follows changes of `keeper.json` and of the policy without a restart. While a file is invalid, it keeps the earlier settings.

Rules such as `--min-batch-size` or `--max-gas-to-value-ratio` (with `--eth-usd-price`) make the keeper wait for cheaper settlement. They
never drop a job. A hold ends `--max-batch-wait-seconds` after the job, or after 15 minutes if that is 0. The gas rules
hold for at least 15 minutes. A job that ends within 5 minutes is never held. A provider that says it drains is not held
either, for 30 minutes, at most once in 6 hours.

A provider decides how many jobs it shows and how small they are. `--max-gas-per-provider-per-day` limits the gas that
the jobs of one provider may use in a UTC day, whatever their deadlines. There is no limit without it. The count is
kept beside the transaction state file. An entry of `keeper.json` can set its own limits: `max_gas_per_day` replaces that
number for this provider, and jobs below `min_job_micro_usdc` are left alone.

The keeper settles only channels whose buyer is an ordinary account, the only kind that providers admit. A job whose
transaction reverts is tried again after a minute, then after 5 and 25 minutes, then hourly, until its time ends.

A job stays unacknowledged until its payment is `--confirmations` blocks deep, 15 by default. If the node cannot read
that block, the keeper settles all the same and acknowledges later.

Per gas the keeper pays at most `--max-fee-gwei` (10) with a tip of at most `--max-priority-fee-gwei` (0.5). The tip is
the one that the node suggests, or the last one it suggested, or 0.01 gwei. If a saved transaction can no longer be
mined, because its number is above the next free one of the wallet, the keeper sends at the free number after 5 minutes.

#### In Docker

`keeper/docker-compose.yml` runs the same keeper as a service, for as many providers as `keeper.json` names. From
`protocol/`:

1. Put `keeper.json` and its policy files into `keeper/config/`. The container reads them as user 10001, and the
   file holds tokens: `sudo chown -R 10001 keeper/config && sudo chmod -R go= keeper/config`.
2. Write `keeper/keeper.env`:

       TIMP_RPC_URL=...
       TIMP_CONTRACT_ADDRESS=0x...
       TIMP_EXPECTED_CHAIN_ID=8453
       TIMP_KEEPER_PRIVATE_KEY=...

   Instead of the last line, `TIMP_KEEPER_PRIVATE_KEY_FILE=/config/keeper.key` reads the key from a file that you put
   into `keeper/config/`.

3. Start it with `docker compose -f keeper/docker-compose.yml up -d --build`.

The image holds `dcap-qvl` and NVIDIA's `nvattest` for the check of a machine, and runs only on amd64. By default the
container settles up to 8 jobs together and holds a job for up to 5 minutes. `TIMP_MIN_BATCH_SIZE`,
`TIMP_MAX_BATCH_WAIT_SECONDS`, `TIMP_MAX_FEE_GWEI`, `TIMP_MAX_PRIORITY_FEE_GWEI`, `TIMP_CONFIRMATIONS` (15, or
`finalized`) and `TIMP_MAX_GAS_PER_PROVIDER_PER_DAY` (none) change its limits. A keeper that
has one fixed provider in `TIMP_PROVIDER_URL` and the variables that belong to it goes on without a change. To move
it to a file, remove those variables and keep its data volume.

`http://127.0.0.1:8080/healthz` and `/api/status` show for each provider whether it is reached and verified, its jobs
that are close to their end or were lost, and the end of its listing. Everybody who reaches this port can read them.
`/healthz` answers 503 only when cycles fail, no provider can be reached, or no cycle has ended for 15 minutes.

Never run two keepers with one wallet: they would use the same transaction numbers. Give each its own key.

#### Alerts

Set `TIMP_ALERT_WEBHOOK_URL` for the keeper, for its container or for `timp up`. Each problem is one POST of
`{"text": "..."}`, repeated at most once an hour, and one more that begins with "Over:" when the problem has been gone
for 5 minutes. If the webhook refuses a message or is down, the program tries again later.

| Setting | Default | Alert |
| --- | --- | --- |
| `TIMP_LOW_GAS_THRESHOLD_WEI` | 1000000000000000 (0.001 ETH) | The wallet holds less ETH than this |
| `TIMP_ALERT_PROVIDER_DOWN_SECONDS` | 300 | For this long, a provider could not be reached or verified, the blockchain node did not answer, or, with `timp up`, no provider was found |
| `TIMP_ALERT_DEADLINE_SECONDS` | 900 | Keeper: a job that is not settled ends within this time |
| `TIMP_ALERT_LISTING_DAYS` | 5 | Keeper: the paid time of a listing ends within these days. Needs `TIMP_MARKET_ADDRESS`, and `market_policy` in `keeper.json` |
| `TIMP_ALERT_LOW_USDC` | 1 | `timp up`: less USDC than this is left, open deposits included |

The keeper also reports jobs that ended without payment, a fee limit that stops settlement, and, at once, a cycle that
has not ended after 15 minutes. It reports a provider whose software is blocked, and, on Base and Base Sepolia, a node
whose newest block is more than 10 minutes old. With `TIMP_MARKET_ADDRESS`, it also reports a listing whose prices
differ from the machine's, and a listing that is gone. `timp up` looks for a
missing provider only after a request has failed.

An alert names wallets, providers and models. It never contains a key, a token, the address of the blockchain node, a
prompt, an answer or the text of an error. A program that is not running sends no alert, so let something else watch
that it runs.

#### Keeping for others

Settling needs no permission, only a token of the machine. The payment always goes to the payee, never to the keeper,
so agree on your pay with each provider.

1. The provider makes a token for you alone and adds it to its own in the user config, with a comma between them:
   `"TIMP_OUTBOX_TOKEN": "own-token,your-token"`. There can be 16. A new token needs a restart of the machine, so
   the provider first runs `timp market drain ... --wait`: a restart erases jobs that are not settled.
2. The provider gives you the machine's address, the token, its payee and its policy file, over a private channel. Put
   them into an entry of `keeper.json`, with the limits that you agreed on. The policy file also names the payment
   contract (`contract`) and the chain (`chain_id`). The blockchain node is your own choice.
3. The keeper writes one line for each settled job to a ledger beside its state file. A bill for one month:

       python -m timp.keeper --statement keeper-tx.json.ledger.jsonl --since 2026-12-01 --until 2026-12-31

   It prints CSV: provider, payee, jobs, settled USDC, your gas in ETH, and the first and last time. The provider can
   compare each transaction with the chain.

What to charge: your cost is the gas. On Base Sepolia, eight jobs settled together took 78,776 gas each, and a job that is
settled alone takes more. Multiply by the gas price, or settle for a few days and divide `gas_eth` of the statement by
`jobs`. A limit such as `min_job_micro_usdc` keeps out jobs that cost more than they bring.

A token shows finished jobs, encrypted, and lets its owner report them as settled; the machine checks that on the chain.
It cannot drain the machine or move money. To end one keeper's access without touching the others:

    timp market revoke-token https://host:8788 --token-file old-token --private-key-file key

It works at once, until the machine's next start. Take the token out of the user config too.

#### Moving or stopping a keeper

The state file holds a transaction that may be on its way, and the ledger holds what was not reported yet. So:

1. Start the new keeper first, on the new computer, with **its own key**, and a copy of `keeper.json` and the policy files.
   It can use the same tokens. Two keepers with different keys do not disturb each other.
2. When it settles jobs, remove the providers from the old one's `keeper.json`, or stop it.
3. Run the old one a last time, so that it finishes its transaction and its ledger:

       python -m timp.keeper --providers-config keeper.json --tx-state-path keeper-tx.json --once

4. Keep the ledger for your books. Send the remaining ETH away only when the state file names no transaction.

To move with the same key instead, stop the old keeper, copy the key, `keeper.json`, the policy files, the state file and
everything whose name begins with it, and only then start the new one. Buyers' programs normally leave an hour, but not always (see "Short authorizations" in
[What this does not solve](#what-this-does-not-solve)), so keep the gap short.

#### Noticing a dead keeper

A keeper that does not run sends no alert. Watch it from another computer with `earnings`. It exits with code 1 if a
job ends within 30 minutes or was lost, and also if the command fails, for example because the machine cannot be reached. Run it
every 2 minutes, because the shortest authorization that a machine accepts lasts 7 minutes. Use your daily key:

    */2 * * * * timp market earnings https://host:8788 --rpc-url URL --policy /path/policy.json --private-key-file /path/daily-key || YOUR_ALERT_COMMAND

A daily key works only if the machine's user config holds `TIMP_MARKET_ADDRESS`. The policy file names the market and
the payment contract. Use full paths if cron does not find `timp`.

#### Two payment contracts

A keeper process serves one payment contract, and refuses a market policy that names another. While machines on the old
and on the new contracts both run, run two processes. Give each its own key, `keeper.json`, policy file and state file.
In one terminal or service:

    export TIMP_CONTRACT_ADDRESS=0xOLD TIMP_KEEPER_PRIVATE_KEY=OLD_KEEPER_KEY
    python -m timp.keeper --providers-config keeper-old.json --tx-state-path keeper-old-tx.json

In another:

    export TIMP_CONTRACT_ADDRESS=0xNEW TIMP_KEEPER_PRIVATE_KEY=NEW_KEEPER_KEY
    python -m timp.keeper --providers-config keeper-new.json --tx-state-path keeper-new-tx.json

Both need `TIMP_RPC_URL`. Stop the old one when its machines are drained. If you move one machine to the new contracts,
drain it with the old policy first.

#### Collecting earnings

What a machine has earned, and what waits:

    timp market earnings https://host:8788 --private-key-file key

It shows running requests, unsettled jobs with the time when the first one ends, lost jobs, and what you can collect. It
exits with code 1 if a job ends within 30 minutes. Lost jobs are counted since the machine's last start.

Move settled earnings to your wallet, or to a checksummed address with `--to`:

    timp market collect --private-key-file key

### Stopping and restarting

A restart erases the disk, with every job that is not settled, and makes new keys. So let it drain first, while
the keeper runs:

    timp market drain https://host:8788 --private-key-file key --wait

If only the provider or the model server crashes, it is started again in the same network, the disk stays, and a keeper
with `payee` in its entry still settles the jobs. A provider that started again has new keys and takes work again, even
if it was draining before.

The command returns with code 0 when the last job is settled as deeply as the keeper wants, and with code 1 if a job was
lost meanwhile. If nothing is settled for a minute, it asks whether a keeper is running. Without `--wait` it returns at once,
with code 1 if jobs are left. Drain cannot be undone, except by a restart. Afterwards run `timp market check`. The
listing stays as it is.

### Changing the price

The price is part of the measured configuration, so a new one needs a restart: drain with `--wait`, write
`app-compose.json` with the new `TIMP_RATES`, start the machine with it, and then make the listing match:

    timp market update ID https://host:8788 --private-key-file key

Between the restart and `update`, buyers refuse the machine because its price is not the listed one.

### Moving to a new software version

A policy can approve two versions of a model at once, so there is time to move. `timp market check` says which one a
machine runs, and warns when it is not the newest.

1. Get the new policy file, the new release's digests, and check out its commit. Keep the old policy file. If you hired
   a keeper, send it a policy that approves both versions now, before you restart, and wait until it has replaced its
   file. With only the old policy it refuses the new software, and jobs are not settled.
2. Drain with the policy that approves the software that runs **now**:

       timp market drain https://host:8788 --policy policy-old.json --private-key-file key --wait

3. Write `app-compose.json` with the new digests and labels, and start the machine with it.
4. Give the keeper the new policy file, and check with it. The keeper reads it without a restart:

       timp market check https://host:8788 --policy policy.json

The listing stays, as long as model, address and prices are the same. If the old version was blocked, do the same: `drain`,
`earnings` and the keeper still work with the old policy file.

### Raising the bond

    timp market raise ID --bond 250 --private-key-file key

`--bond` is the new total in USDC. The listing stays, and so does the date until which it is paid. You pay the difference and
a fee for it: the normal fee for the time that is paid ahead, and for 30 days at least. If less than 29 days are left,
the command asks you to run `renew` first, because the raise then costs only what you use. `--pay-30-days` raises at
once. If somebody renews your listing at the same moment, the fee would be higher, and the raise is refused. A bond
cannot be lowered, except by leaving. An expired listing must be renewed before it can be raised.

### Two keys

The payee's address owns the listing, the bond and the earnings. Its key can stay on another computer, because an owner
can name a second key for daily work:

    timp market daily-key 0xDailyKey --private-key-file owner-key

| | Owner's key (the payee) | Daily key | Anybody |
| --- | --- | --- | --- |
| `register`, `exit`, `withdraw`, `collect`, `daily-key` | yes | no | no |
| `update`, `raise`, `drain`, `earnings`, `revoke-token` | yes | yes | no |
| `renew`, `prune`, run a keeper | yes | yes | yes |

There is one daily key for all listings of an owner. Anybody can name any address as a daily key, so `raise` with a
daily key also needs `--owner 0xYourPayee`: otherwise a mistyped ID could give your money to a stranger. The daily key
pays for `raise` and `renew` with its own USDC, and a bond that it raises belongs to the owner.

A thief with the daily key can point the listing at a wrong address or price, so that buyers no longer find the
machine, and can drain the machine. The thief can also point it at another genuine machine that names you as payee and
then fails. Buyers who used that machine rank all your machines lower, until one of them serves that buyer or about a
day has passed. Machines name their payee themselves, so buyers never pay the thief. The thief can also take the USDC
and ETH on the daily key itself, so keep little there. To end it, name another daily key, or `none`, with the owner's
key. The old key is worthless from that transaction on, also for machines that already run. Then run `update` for each
listing, and restart a machine that was drained.

### Leaving

Drain with `--wait` and `collect` first. Then:

    timp market exit ID --private-key-file key
    timp market withdraw ID --private-key-file key     # 7 days later

The whole bond comes back. The fee for the current 30 days does not.

### Staying listed

    timp market list MODEL --owner 0xYourPayee --warn-days 5

prints the days left on each fee, and exits with code 1 if one ends within 5 days or if you have no listing for
this model. `timp market show ID --warn-days 5` does the same for one listing. Put one of them in a cron job, and pay with
`timp market renew ID`. With several listings of one model use `show` for each, because `list` cannot miss one that
was removed. Anybody can pay a renewal, not only the owner. The keeper can warn you too, see [Alerts](#alerts).

### Payee key lost or stolen

The payee owns the listing, the bond and the earnings. No command gives a listing another owner. The commands below
need the variables of step 3 of [Running a provider](#running-a-provider).

**Lost.** The bond cannot be withdrawn, and earnings cannot be collected. Jobs that are settled later go to the same
address, so they are lost too. A daily key that you named before can still drain the machine, but cannot move money.
Make a new key, start the machine with the new `TIMP_PROVIDER_ADDRESS`, check it, `register` it with a new bond, and put
the new `payee` in `keeper.json`. The old listing ends when its fee runs out.

**Stolen, and you still have it.** You and the thief can do the same things. Whichever transaction that moves the money is
mined first wins. A new daily key does not help, because the owner's key can replace it.

1. Collect to a new address now. Make the new key on another computer:

       timp key new new-key
       timp market collect --private-key-file key --to 0xNewChecksummedAddress

2. Leave, to start the 7 days of the bond. If it says that the listing is not active, `timp market mine --owner
   0xOldPayee` shows from when the bond is free.

       timp market exit ID --private-key-file key

3. Drain while the keeper runs, then collect again:

       timp market drain https://host:8788 --private-key-file key --wait
       timp market collect --private-key-file key --to 0xNewChecksummedAddress

4. Start the machine with the new payee, check it, `register` it with a new bond, and change `payee` in `keeper.json`.
5. As soon as the bond is free, withdraw it. Keep some ETH for gas on the old address for this.

       timp market withdraw ID --private-key-file key --to 0xNewChecksummedAddress

### Hardware failed, or a move to another host

Jobs that no keeper has settled are on the old machine's disk. If the machine is dead, they are lost. Settled earnings
are safe, and `timp market collect` does not need the machine. For a planned move, drain first, with the keeper running:

    timp market drain https://old-host:8788 --private-key-file key --wait

Then start the new machine with the same `app-compose.json` and user config. Check it, buy one answer, and move the
listing to it:

    timp market check https://new-host:8788
    timp chat --provider https://new-host:8788 --unlisted --model MODEL --private-key-file buyer-key "hello"
    timp market update ID https://new-host:8788 --private-key-file key

In `keeper.json`, change the address of the entry. The listing keeps its number, bond and paid time. A policy that names
`ppids` accepts only those processors, and `check` says if it refuses the new one.

### Change of model

A listing keeps its model. You need a release, and a policy, with software for the new one. You also need a second bond
until the old one is free.

1. Drain with `--wait` while the keeper runs, then `timp market collect --private-key-file key`.
2. Leave with the old listing: `timp market exit OLD_ID --private-key-file key`.
3. Start the machine with the new release, check it and buy one answer, as in steps 1 to 3 of
   [Running a provider](#running-a-provider). Give the keeper the new policy file.
4. `timp market register https://host:8788 --bond 100 --private-key-file key`
5. 7 days after step 2: `timp market withdraw OLD_ID --private-key-file key`

## Buying answers

You can buy once a policy is published, or with a policy that you wrote yourself. A policy with GPUs, as on Base mainnet,
also needs NVIDIA's `nvattest` program on your computer.

You need a key with USDC and a little ETH, the two contract addresses, and a policy file:

    timp key new key
    export TIMP_RPC_URL=... TIMP_CONTRACT_ADDRESS=0x... TIMP_MARKET_ADDRESS=0x... TIMP_MARKET_POLICY=policy.json
    timp chat --model MODEL --private-key-file key "hello"
    TIMP_PROXY_TOKEN=... timp up --private-key-file key

`timp up` is a proxy with the OpenAI interface on `http://127.0.0.1:8787/v1`. Programs use the value of
`TIMP_PROXY_TOKEN`, which you choose, as their API key.

| Setting | Meaning |
| --- | --- |
| `--budget-usd`, `TIMP_BUDGET_USD` | Most money locked in deposits at one time. Default 1 USD |
| `--daily-usd`, `TIMP_DAILY_USD` | Most money spent in any 24 hours. Default: same as the budget. Above it, requests get 402 |
| `TIMP_MAX_PRICE_PER_1M_USD` | Highest accepted price for a million tokens. Default 100 USD |
| `TIMP_MAX_FEE_PER_GAS_GWEI` | Highest gas price that any `timp` command signs for. Default 5 gwei |
| `TIMP_MAX_TX_FEE_ETH` | Most gas money for one transaction. Default 0.002 ETH |
| `--allow-origin URL` | Lets web pages of this exact origin use the proxy. By default none can |
| `TIMP_ALERT_WEBHOOK_URL` | Send alerts about low money and missing providers, see [Alerts](#alerts) |
| `--no-auto-reclaim` | Do not take expired deposits back every 10 minutes |

Unused deposits come back at most two hours after they were made. `timp reclaim` does it by hand. If the wallet file
is lost, `timp reclaim --from-block N` finds the deposits of the key on the chain, and names those that have not
expired. N is a block before the first deposit. After a move to new contracts, `timp reclaim --all-contracts` also takes
money back from the old ones. `timp status` shows balances, and `timp export` prints every job as CSV. In its
`settled` column, `yes` is a payment that is final, with a verified amount; `unconfirmed` is a payment that is not final
yet or whose amount is not verified yet, so run the export again later; `no` is a job without a payment.

`timp chat` prints the cost of the answer to the error output, and says when it makes a deposit. If the reply is lost, it
prints a command that fetches the same answer without a second payment. To be able to do that after closing the terminal
too, choose the name yourself with `--idempotency-key NAME`. With `timp up` and the SDK, a request field that would change the answer and
is not supported, such as `stop` or `response_format`, is refused before anything is paid.

The blockchain node is not trusted on its own. A voucher or a deposit attempt counts as expired only when the node's
clock and your own clock both say so, and a job counts as cheaper than its authorized amount only with the meter's
signature.

### A buyer's key has leaked

Whoever has the key can move the USDC and ETH of its address, and can take back and move its expired deposits. Act in
this order. `TIMP_RPC_URL` and `TIMP_CONTRACT_ADDRESS` must be set.

1. Stop `timp up` and every program that uses the key.
2. Make a new key and send the USDC to it. `timp` does not move ETH.

       timp key new new-key
       timp withdraw 0xNewAddress --private-key-file key --expected-chain-id 8453

3. Deposits that are still open return to the old address only. At most two hours later, take them and move them:

       timp reclaim --all-contracts --private-key-file key
       timp withdraw 0xNewAddress --private-key-file key --expected-chain-id 8453

   `--all-contracts` also takes deposits back from earlier payment contracts. Repeat both until `timp status` shows no
   deposit and no USDC.
4. Move the remaining ETH with a wallet program.

Use 84532 for Base Sepolia. If your files leaked too, the reader key can open the answers that are on the chain for
this wallet, and nothing changes that. Give the new key a new wallet file and reader key in every command:
`--db ~/.timp/new-wallet.db --reader-key-file ~/.timp/new-reader.key`.

### Leaving as a buyer

Set `TIMP_RPC_URL` and `TIMP_CONTRACT_ADDRESS` first.

1. Stop `timp up`. Wait two hours after your last deposit.
2. Take the deposits back, also those in earlier payment contracts:
   `timp reclaim --all-contracts --private-key-file key`
3. Keep your books, if you need them: `timp export --private-key-file key > jobs.csv`
4. Send the USDC to your other wallet:
   `timp withdraw 0xYourAddress --private-key-file key --expected-chain-id 8453`
5. Run `timp status`. If it still shows a deposit or USDC, repeat steps 2 and 4: only this key can take them. If you ever
   lost or replaced the wallet file, first look for older deposits with `timp reclaim --from-block N`.
6. Move the remaining ETH with a wallet program.
7. Only then delete the wallet file (`~/.timp/wallet.db` and the files beside it that start with its name), the reader key
   (`~/.timp/reader.key`) and your key file. The wallet file holds your answers as plain text. The encrypted answers
   on the chain stay, and without the reader key you cannot open them any more.

### Reading an answer while it is written

`timp chat --stream`, `chat_stream()` and `/v1/chat/completions` with `"stream": true` show the text while the model
writes it. One check needs the whole answer: the machine signs one statement over the full text, its finish reason
and its token counts, and that statement is also what the provider is paid for. For this reason, earlier versions
showed nothing until the end. A buyer who reads earlier does not lose the proof, but gets it last. Until then only the
connection vouches for the text: it is encrypted to the TLS key of the machine that was verified before the deposit.

- **Treat the text as verified only when the finish reason arrives.** It comes in the last event, after the client
  compared the signed statement with exactly the text that it showed. If they differ, or if the signature does not
  come, the stream ends with an `error` event, without a finish reason and without `[DONE]`, and the failure counts
  against the provider.
- **The headers `x-timp-job` and `x-timp-channel` come first, the cost comes last**, because nobody knows it earlier:
  `timp.actual_charge` in the last event, in micro-USDC. OpenAI clients ignore the extra field `timp`. A stored answer,
  such as a retry with the same key, has the header `x-timp-charge` too.
- **Close the connection to stop.** The model then stops, and the provider is paid for the prompt and for the words
  written so far. The model server says only at the end how much of the prompt was cached, so an answer that ends early
  pays the full price for the prompt, but never more than the authorized amount. The client learns the lower price
  only from the chain. Until then it counts the full authorized amount.
- **A retry with the same `Idempotency-Key`** gives the same text for the same payment. If the first connection ended
  in the middle, that is the part written until then, with the finish reason `length`. Retry with `"stream": true` as before:
  without it, an interrupted answer comes back only after a keeper has settled it.
- An answer that takes longer than the time limit of the model server (120 seconds) ends there, signed, with `length`.

Two kinds of request still get the whole answer at once: `/v1/responses`, and prompts that a third party's user has
sealed, because the payer cannot compare their sealed pieces with the signed answer.

### For an API that pays for its users

- Answers carry `x-timp-charge`, `x-timp-job` and `x-timp-channel`. Live answers name the cost in their last event.
- Send an `Idempotency-Key` with every request, with a prefix for each user. A retry with the same key is not paid
  twice. Without a key, do not repeat a request that failed with `x-should-retry: false`: it may be paid already.
  If the node says that the job of a key was never paid and its voucher has expired, the request fails with
  `authorization_expired` (409). A new `Idempotency-Key` then makes a new paid request.
- `x-timp-provider` chooses the provider. Do not pass this header on from users, because the wallet pays the price of
  the provider that they choose.
- Use one wallet file for all processes with one key. Limits then hold for all of them together.

## Publishing a policy

    python3 enclave/render_compose.py --market-policy --deployment deployment.json \
      enclave/docker-compose.gpu-tdx.yml > policy.json

This fills in the software and the addresses of the contracts. Add the `platforms` and `gpus` that you trust. The client refuses a policy without
platforms, and on Base mainnet one without GPUs. When a machine's platform is refused, `timp market check` prints
the four values that it reports. Compare them with values from a machine that you trust before you approve them. `MarketPolicy` in `timp/market.py` describes every field.

A model can have several accepted versions: write a list `[{"compose": ..., "app_compose": ...}, ...]` instead of
the single object, the newest first. Publish the new version next to the old one, and remove the old one when
providers have moved. `timp market check` says which version a machine runs.

### Blocking broken software

A policy file stays on each buyer's computer, so a mistake in approved software needs another way to reach them.
The field `blocklist` names a `SoftwareBlocklist` contract. On Base mainnet the client refuses a policy without it.

The client reads it at most once a minute: before it chooses a provider, directly before a deposit and a payment
authorization, and again just before a prompt leaves. A
machine that relies on a blocked entry gets no new deposit and no prompt, also if a channel with it is open. If the
blockchain node fails, the last answer is good for 10 minutes. Then the client stops, because it cannot know.

    timp market software --policy policy.json                  # every approved entry, its ID and its state
    timp market software --policy policy.json --block ID       # the transaction for the Safe to send

Every version of a model, every platform and every GPU profile is one entry. Two policies that approve exactly the
same thing share its ID. Blocking is for ever. To allow the software again, publish a policy with a new version.

Keepers still settle finished jobs of a machine with blocked software, and `timp market drain` still works. Both check
the machine against the provider's own policy file, so a provider keeps the blocked version in that file until the
machine is drained. A keeper that has verified a machine goes on without it, but not after a restart of the keeper.

Whoever controls the Safe can stop buyers from using the approved software, but cannot approve other software or
take money. A buyer whose blockchain node lies does not see a block.

## Trying it out

To run the whole market on one computer, with hostile providers: `python scripts/market_simulator.py`.

## Deploying the contracts

[LAUNCH.md](LAUNCH.md) has the whole way from a Safe to the first sale, and [INCIDENT.md](INCIDENT.md) what to do when
approved software is broken.

    scripts/deploy_market.sh --help

It deploys `ProviderMarket`, `MarketChannel` and `SoftwareBlocklist` together and writes a new file in `deployments/`. The fees, their
recipient and all other values must be given. They cannot be changed later. The recipient must be able to call
`withdraw` on `MarketChannel`, so it cannot be the deposit address of an exchange. The share of answers that waits is
read as the whole credit of this address in `MarketChannel`, so use an address that does nothing else. On Base mainnet the fee recipient and
the owner of the blocklist must each be a Safe that already exists there, `EXPECTED_SAFE_OWNER` must be one owner of both,
and the token must be Circle's native USDC. Write the address of the blocklist into the policy. If the script stops early, it
records what is on the chain.

`timp market fees` shows both kinds of fee that wait, and the transactions that move them. Anybody can send the listing
fees to the recipient. Only the recipient can collect its share of the answers. A Safe does this with one of its own
transactions; `timp market collect` needs a private key file and is for providers.

A deposit's deadline can be at most 30 days ahead; `open` refuses a later one. A buyer is an ordinary key, also one
with an EIP-7702 delegation. Other contracts can only open a channel in the EIP-1271 mode, which providers refuse.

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
- **A dishonest blockchain connection** can hide listings, freeze them in time, or hide that software was blocked. Buyers should use
  their own.
- **The issuer of USDC.** It can pause the token or block the market contract. Bonds and fees then stay
  locked until it reverses that. A pause of more than 14 days can also cost a provider its listing.
- **A stuck transaction of a buyer.** If gas becomes expensive before a buyer's transaction is mined, later
  deposits and reclaims wait until it is mined, or until the owner replaces it from another wallet program with one that
  has the same number. No money is lost.
- **Very small jobs.** The payment contract cannot charge less than 1 micro-USDC. A very short answer from a
  very cheap provider is refused. The text of a live answer appears only once it costs that much.
- **Unsettled earnings on a failed machine.** The disk is erased at every start, so a crash of the machine
  loses the jobs that no keeper has settled. `timp market drain` helps only before a planned stop.
- **Short authorizations.** A buyer with other software can sign one that ends soon. The provider requires 420
  seconds: 300 for the keeper, and the longest answer. The keeper must then be quick.
- **Refusals after the authorization.** A provider that fails then can still settle later, so the client counts the
  full amount as spent for up to two hours. A few failures can use up a small budget for that time.
- **Secrecy for ever.** Each settled answer is on the chain for ever, encrypted for the buyer's reader key. Whoever
  gets that key later can open all of them.
- **Very long answers.** An answer is cut at about 4,000 tokens or 32 KB, reasoning included, and then has the
  finish reason `length`. The buyer pays for every token that the model wrote, also for those that were cut off. A live
  answer stops at that point instead.
- **Live text before its end.** A program that acts on live text acts on text without a signature. It must wait for the
  finish reason if that matters.
- **Answer quality.** The checks prove which model and software ran, not that an answer is good.
