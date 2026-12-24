# Market indexer

`timp/indexer.py` reads the events of `ProviderMarket` and the payment contract into SQLite and writes
one JSON file for a website and for the creator's analytics. Anyone can run it. No client depends on it.

## Run

```sh
python -m timp.indexer --rpc-url URL --market 0x.. --contract 0x.. \
  --db market.db --out market.json --start-block N --model MODEL_NAME
```

| Option | Meaning |
| --- | --- |
| `--rpc-url`, `--market`, `--contract` | Or `TIMP_RPC_URL`, `TIMP_MARKET_ADDRESS`, `TIMP_CONTRACT_ADDRESS`. |
| `--start-block N` | Block of the earlier of the two deployments. Used only for a new database. The default, 0, is slow on a public chain. |
| `--model NAME` | Show this name instead of the model's hash. Repeatable. |
| `--once` | One round, then exit. Exit code 1 if it failed. |
| `--interval 60` | Seconds between rounds. |
| `--confirmations N` | Read up to head minus N. Default: the block tagged `finalized`, so there is no reorganization handling. |

A database belongs to one chain, market and payment contract; another one is refused. Each step of
2,000 blocks is saved together with its position, so a failed round keeps earlier progress and the
next one continues there. The JSON file is replaced in one step, and only after a successful round.

## The file

All amounts are integer micro-USDC. All times are Unix seconds. Dates are UTC.

| Field | Meaning |
| --- | --- |
| `schema`, `chain_id`, `block`, `block_time` | Format version 1, and the last block read. |
| `listings[]` | `id`, `provider`, `model`, `url`, `rates` (uncached, cached, visible, reasoning, per million tokens), `bond`, `listed_at`, `paid_until`. |
| `listings[].daily_key` | The key that may update and raise the listings of this provider, or `null`. |
| `listings[].url` | `null` unless the client would accept it (`clean_url`). |
| `listings[].state` | `active`, `expired` (fee ran out), `leaving` (bond locked or not yet taken) or `gone` (bond withdrawn). |
| `listings[].provider_jobs`, `provider_gross` | Settled jobs and their charges for the provider's address, on all its listings together. |
| `models[]` | For active listings with a usable address: `model`, `providers` (distinct addresses), `min_rates` (lowest of each rate, possibly from different providers). |
| `creator.listing_fees`, `answer_fees` | Totals. Listing fees include those for raising a bond. Answer fees are the `Fee` events; a payment contract without them gives 0. |
| `creator.unswept` | Listing fees not yet sent to the recipient by `sweepFees`. |
| `creator.daily[]` | `date`, `listing_fees`, `answer_fees`, `gross`, `jobs`, `unique_buyers`, `new_buyers` (first job ever), `active_providers` (with a job), `listings` (registered that day). Days with no activity are left out. |

Jobs, charges and buyers cover every channel of the payment contract, including providers that are not
listed. A job counts on the day it was settled, not the day the answer was given.

## What the numbers do not prove

Volume, jobs and buyers are not signs of quality, because a provider can buy from itself for little
more than gas. A listing is an advertisement: the file does not show that a machine is up or that it
passes any buyer's check.
