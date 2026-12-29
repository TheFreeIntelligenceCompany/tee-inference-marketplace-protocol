# Get paid: the keeper

A **keeper** collects your machine's finished answers and claims their payment on the chain. The money goes to your payment address, never to the keeper. A job that is not claimed before its permission ends, at most two hours, is never paid. So run the keeper all the time.

## Set it up

Use a computer with `timp` and `nvattest`, as in [Ask your first question](quickstart.html). The keeper gets its own key with a little ETH for gas. Never run two keepers with one key.

```
timp key new keeper-key
```

Write `keeper.json`, next to `policy.json`. The token is the one in your machine's configuration.

```
{"https://YOUR_HOST:8788": {
  "outbox_token": "YOUR_TOKEN",
  "market_policy": "policy.json",
  "payee": "0xYourAddress"}}
```

Start it from the `protocol` folder:

```
export TIMP_RPC_URL=https://YOUR_NODE
export TIMP_CONTRACT_ADDRESS=$(python3 -c 'import json; print(json.load(open("policy.json"))["contract"])')
export TIMP_EXPECTED_CHAIN_ID=8453
python -m timp.keeper --providers-config keeper.json --tx-state-path keeper-tx.json --private-key-file keeper-key
```

The keeper checks your machine before it sends the token. It follows restarts of the machine and changes of the two files by itself. Keep `keeper-tx.json` and the ledger file beside it: they record what is on its way and what was paid.

## See what you earned

On the computer where you manage the machine, with `TIMP_RPC_URL` and `TIMP_MARKET_POLICY` set:

```
timp market earnings https://YOUR_HOST:8788 --private-key-file owner-key
timp market collect --private-key-file owner-key
```

`earnings` shows running requests, unpaid jobs, lost jobs and what you can collect. It ends with an error code if a job ends within 30 minutes. `collect` moves the money to your wallet.

A monthly list of claimed jobs, as CSV:

```
python -m timp.keeper --statement keeper-tx.json.ledger.jsonl --since 2027-01-01 --until 2027-01-31
```

## Alerts

Set a **webhook**, an address that receives a short message for each problem, before you start the keeper.

```
export TIMP_ALERT_WEBHOOK_URL=https://YOUR_WEBHOOK
```

| Setting | Default | Sends a message when |
| --- | --- | --- |
| `TIMP_LOW_GAS_THRESHOLD_WEI` | 1000000000000000 (0.001 ETH) | The keeper's wallet holds less ETH |
| `TIMP_ALERT_PROVIDER_DOWN_SECONDS` | 300 | Your machine or the node did not answer for this long |
| `TIMP_ALERT_DEADLINE_SECONDS` | 900 | An unpaid job ends within this time |
| `TIMP_ALERT_LISTING_DAYS` | 5 | Your listing fee runs out within these days. Needs `TIMP_MARKET_ADDRESS` |

A keeper that is not running sends nothing. Run `earnings` from another computer every few minutes to notice that.

## Run it in Docker

From the `protocol` folder, put `keeper.json` and `policy.json` into `keeper/config/`, and give the folder to the container's user:

```
sudo chown -R 10001 keeper/config && sudo chmod -R go= keeper/config
```

Write `keeper/keeper.env` with `TIMP_RPC_URL`, `TIMP_CONTRACT_ADDRESS`, `TIMP_EXPECTED_CHAIN_ID=8453` and `TIMP_KEEPER_PRIVATE_KEY`. Then:

```
docker compose -f keeper/docker-compose.yml up -d --build
```

`http://127.0.0.1:8080/healthz` and `http://127.0.0.1:8080/api/status` show its state.

## Let somebody else run it

Anyone can claim for you, and the money still goes to you. Give them a token of their own: add it to `TIMP_OUTBOX_TOKEN` after a comma, which needs a restart. Send them the machine's address, the token, your payment address and the policy file. To end their access at once:

```
timp market revoke-token https://YOUR_HOST:8788 --token-file their-token --private-key-file owner-key
```
