# Deposits, prices and refunds

## How a payment works

1. Your program chooses a provider that passed every check.
2. It opens a **channel**: a deposit in the payment contract that only this provider can be paid from. A channel lives for two hours.
3. For each request it signs a permission to take at most a certain amount.
4. The provider answers and signs what it counted. Its keeper takes exactly that amount.
5. After the channel's deadline you can take back what was not used. It does not move by itself: `timp reclaim` closes the channel and withdraws your money. `timp up` does this for you.

Your program stops using a channel after about 57 minutes and opens a new one when you next ask, so that the provider always has time to be paid.

## Limits on your money

| Setting | Default | Meaning |
| --- | --- | --- |
| `--budget-usd`, `TIMP_BUDGET_USD` | 1 USD | Most money locked in deposits at one time. Expired remainders under 0.01 USD are not counted |
| `--daily-usd`, `TIMP_DAILY_USD` | Same as the budget | Most money spent in any 24 hours. Above it, requests are refused |
| `TIMP_MAX_PRICE_PER_1M_USD` | 100 USD | Highest price for a million tokens that you accept |
| `TIMP_MAX_FEE_PER_GAS_GWEI` | 5 | Highest gas price that `timp` signs for |
| `TIMP_MAX_TX_FEE_ETH` | 0.002 | Most gas money for one transaction |

## Prices

A **token** is a small piece of text. Each provider sets four prices in USDC for a million tokens: input, cached input (text that the model has just seen), output, and reasoning. Your program uses a cheap machine that passes the checks. It does not search the whole market for the lowest price. It refuses a machine whose price is not the listed one.

See the current listings on the [market page](../market.html), or ask:

```
timp market list MODEL
```

A creator's share of at most 5% comes out of the provider's part. It is not added to your price. You also pay gas for your own deposits and withdrawals.

## Refunds

Unused deposits can be taken back about two hours after they were made. `timp up` does this by itself, at start and every 10 minutes, for amounts of at least 0.01 USD. After `timp chat`, do it yourself:

```
timp reclaim --private-key-file ~/.timp-keys/key
```

If a provider fails after you signed a permission, it can still be paid for that request. Your program counts the full amount as spent for up to two hours.

`timp` keeps your deposits and answers in `~/.timp/wallet.db`. If you lose that file, find your deposits on the chain. `N` is a block number from before your first deposit:

```
timp reclaim --from-block N --private-key-file ~/.timp-keys/key
```

## Your records

```
timp status --private-key-file ~/.timp-keys/key
timp export --private-key-file ~/.timp-keys/key > jobs.csv
```

`export` lists every request with its cost in millionths of a USDC. In the `settled` column, `yes` is final, `unconfirmed` means run it again later, and `no` means not paid so far. A request that is pending or delivered can still be paid.

## Take your money out

Stop `timp up`, wait two hours after your last deposit, then:

```
timp reclaim --all-contracts --private-key-file ~/.timp-keys/key
timp withdraw 0xYourAddress --private-key-file ~/.timp-keys/key --dry-run
```

The dry run sends nothing. If it shows the right address and amount, send:

```
timp withdraw 0xYourAddress --private-key-file ~/.timp-keys/key
```

`timp` does not move ETH. Use a wallet program for that.

## What stays on the chain

Each paid answer is stored on the blockchain for ever, encrypted so that only your **reader key** opens it. That key is `~/.timp/reader.key`. Whoever gets it later can open all your past answers, so keep it private.

Your computer also keeps your answers, as plain text, in `~/.timp/wallet.db`. Whoever can read that file can read them without the reader key.
