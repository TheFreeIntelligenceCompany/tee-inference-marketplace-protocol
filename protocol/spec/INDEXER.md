# Market indexer

`timp/indexer.py` reads the events of `ProviderMarket` and the payment contract into SQLite and writes
one JSON file for a website and for the creator's analytics. Anyone can run it. No client depends on it.

## Run

```sh
python -m timp.indexer --rpc-url URL --deployment deployments/market.json \
  --db market.db --out market.json --model MODEL_NAME
```

| Option | Meaning |
| --- | --- |
| `--deployment FILE` | The record of `deploy_market.sh`. It gives market, contract and start block. A different value beside it is refused. |
| `--rpc-url`, `--market`, `--contract` | Or `TIMP_RPC_URL`, `TIMP_MARKET_ADDRESS`, `TIMP_CONTRACT_ADDRESS`. |
| `--start-block N` | Block of the earlier of the two deployments. Used only for a new database. The default, 0, is slow on a public chain. |
| `--model NAME` | Show this name instead of the model's hash. Repeatable. |
| `--once` | One round, then exit. Exit code 1 if it failed. |
| `--interval 60` | Seconds between rounds. |
| `--confirmations N` | Read up to head minus N. Default: the block tagged `finalized`. The hash of the last indexed block is stored; if the chain no longer has it, the indexer stops and needs a new `--db`. |

With `TIMP_ALERT_WEBHOOK_URL`, three failed rounds in a row and a stop of the indexer are reported, see
[Alerts](MARKET.md#alerts).

A database belongs to one chain, market and payment contract; another one is refused. Each step of
2,000 blocks is saved together with its position, so a failed round keeps earlier progress and the
next one continues there. The JSON file is replaced in one step, and only after a successful round.

## The file

All amounts are integer micro-USDC. All times are Unix seconds. Dates are UTC.

| Field | Meaning |
| --- | --- |
| `schema`, `chain_id`, `block`, `block_time` | Format version 1, and the last block read. |
| `updated_at` | When the indexer last finished a round. An old value means that it does not run. |
| `market`, `contract` | Addresses of `ProviderMarket` and the payment contract. |
| `terms` | `min_bond`, `listing_fee_bps` (of the bond, for 30 days) and `answer_fee_bps` (of each answer; 0 for a payment contract without a fee), read from the contracts. |
| `listings[]` | `id`, `provider`, `model`, `url`, `rates` (uncached, cached, visible, reasoning, per million tokens), `bond`, `listed_at`, `paid_until`. |
| `listings[].daily_key` | The key that may update and raise the listings of this provider, or `null`. |
| `listings[].url` | `null` unless the client would accept it (`clean_url`). |
| `listings[].state` | `active`, `expired` (fee ran out), `leaving` (bond locked or not yet taken) or `gone` (bond withdrawn). |
| `listings[].provider_jobs`, `provider_gross`, `provider_fees` | Settled jobs, their charges and the creator's share of these, for the provider's address, on all its listings together. |
| `models[]` | For active listings with a usable address: `model`, `providers` (distinct addresses), `min_rates` (lowest of each rate, possibly from different providers). |
| `creator.listing_fees`, `answer_fees` | Totals. Listing fees include those for raising a bond. Answer fees are the `Fee` events; a payment contract without them gives 0. |
| `creator.unswept` | Listing fees not yet sent to the recipient by `sweepFees`. |
| `creator.unwithdrawn` | The creator's share of answers that is still in the payment contract, or `null` if it could not be read. It is the whole credit of the fee address, so use an address that does nothing else. |
| `creator.daily[]` | `date`, `listing_fees`, `answer_fees`, `gross`, `jobs`, `unique_buyers`, `new_buyers` (first job ever), `active_providers` (with a job), `listings` (registered that day). Days with no activity are left out. |

Jobs, charges and buyers cover every channel of the payment contract, including providers that are not
listed. A job counts on the day it was settled, not the day the answer was given.

## Website

`website/` is a static page that shows the file: prices and commands for buyers, costs, prices of others and one
provider by address for providers, and income, volume, providers and wallets over time for the creator. It is
`website/market.html`. `index.html` is the front page. The pages under `website/docs/` are built with
`python3 website/build.py`. The site loads nothing from other servers.

Look at it with a simulated market:

```sh
python scripts/market_simulator.py --out website/market.json
python -m http.server 8000 --bind 127.0.0.1 --directory website
```

Then open `http://127.0.0.1:8000/market.html`. For a real market, let the indexer write to `--out website/market.json`.

- **Another address for the file.** Change `<meta name="market-data">` in `market.html`. If it is on another
  server, also add that server to `connect-src` in the Content-Security-Policy above it. That server must allow the page with
  `Access-Control-Allow-Origin`. The address is not a parameter of the link: a stranger could then
  send people to this page with their own contract addresses in the commands.
- **Header.** A web server should also send `Content-Security-Policy: frame-ancestors 'none'`, which a page
  cannot set for itself.
- **Hostile text.** Names and addresses only become text, never HTML or a link. A model name with characters
  that a shell could interpret does not get into the commands.
- **Old file.** The page warns when `block_time` is more than two hours ago. It says that the indexer has stopped if `updated_at` is
  also more than 10 minutes old, and that the blockchain or its node is behind if `updated_at` is fresh. The page reads
  the file again every minute while it is visible, and keeps the last good data if that fails.
- **Before hosting.** The install commands clone the tag `market-beta-1`, so the tag must exist. The site serves the
  buyer policy as `website/policy.json`. Build the documentation first.

`tests/test_website.py` needs Chrome or Chromium.

## What the numbers do not prove

Volume, jobs and buyers are not signs of quality, because a provider can buy from itself for little
more than gas. A listing is an advertisement: the file does not show that a machine is up or that it
passes any buyer's check.
