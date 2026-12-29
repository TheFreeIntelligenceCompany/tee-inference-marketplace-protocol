# Change, move or leave

A restart erases the machine's disk, with every job that is not yet claimed. So always **drain** first: the machine stops taking new work while your keeper claims the rest.

These commands need `TIMP_RPC_URL` and `TIMP_MARKET_POLICY`, as in [List a machine](sell.html). `ID` is your listing number.

```
timp market mine --owner 0xYourAddress
```

It shows your listings and what to do next for each.

## Restart safely

Keep the keeper running.

```
timp market drain https://YOUR_HOST:8788 --private-key-file owner-key --wait
```

Exit code 0 means that the last job is claimed. A drain can only be undone by a restart.

## Change your price

The price is part of the checked configuration. Drain, change `TIMP_RATES`, build `app-compose.json` again, restart the machine with it, and then update the listing:

```
timp market update ID https://YOUR_HOST:8788 --private-key-file owner-key
```

Between the restart and the update, buyers refuse the machine.

## Move to new software

A policy can approve two versions for a while.

1. Get the new policy file and keep the old one. Give your keeper a policy that approves both.
2. Drain with the policy that approves the software that runs now:

```
timp market drain https://YOUR_HOST:8788 --policy policy-old.json --private-key-file owner-key --wait
```

3. Build `app-compose.json` with the new images, restart, and check:

```
timp market check https://YOUR_HOST:8788 --policy policy.json
```

## Move to another host

Drain, start the new machine with the same files, check it, buy one answer, then point the listing at it and change the address in `keeper.json`:

```
timp market update ID https://NEW_HOST:8788 --private-key-file owner-key
```

The listing keeps its number, bond and paid time. If the old machine is dead, its unclaimed jobs are lost. Money that was already claimed is safe.

A listing keeps its model. To sell another model, leave and list again.

## Raise the bond

```
timp market raise ID --bond 250 --private-key-file owner-key
```

`250` is the new total. You pay the difference and a fee for it.

## Stay listed

```
timp market show ID --warn-days 5
timp market renew ID --private-key-file owner-key
```

The first command ends with an error code if the fee runs out within 5 days, so you can run it on a schedule.

## Use a daily key

Your owner key controls the bond and earnings. Keep it off your work computer by naming a second key for daily tasks:

```
timp market daily-key 0xDailyKeyAddress --private-key-file owner-key
```

The daily key can update, raise, drain, show earnings and revoke tokens. It cannot take the bond or earnings. `none` in place of the address removes it.

## Leave

```
timp market drain https://YOUR_HOST:8788 --private-key-file owner-key --wait
timp market collect --private-key-file owner-key
timp market exit ID --private-key-file owner-key
```

Seven days later:

```
timp market withdraw ID --private-key-file owner-key
```

The whole bond comes back. The fee for the current 30 days does not.

## If your owner key is lost or stolen

**Lost:** the bond cannot be withdrawn and earnings cannot be collected. Start again with a new key.

**Stolen:** whoever moves the money first gets it. Collect to a new address, leave, and withdraw as soon as the seven days are over:

```
timp market collect --private-key-file owner-key --to 0xNewAddress
timp market exit ID --private-key-file owner-key
timp market withdraw ID --private-key-file owner-key --to 0xNewAddress
```
