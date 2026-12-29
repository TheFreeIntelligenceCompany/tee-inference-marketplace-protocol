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
timp market drain https://YOUR_HOST:8788 --private-key-file ~/.timp-keys/owner-key --wait
```

Exit code 0 means that the last job is claimed. A drain can only be undone by a restart.

## Change your price

The price is part of the checked configuration. Drain, change `TIMP_RATES`, build the files again, restart the machine with them, and then update the listing. On Phala that is [steps 1 and 3](phala.html#1-build-the-files); on your own host, build `app-compose.json` again.

```
timp market update ID https://YOUR_HOST:8788 --private-key-file ~/.timp-keys/owner-key
```

Between the restart and the update, buyers refuse the machine.

## Move to new software

A policy can approve two versions for a while.

1. Get the new policy file and keep the old one. Give your keeper a policy that approves both.
2. Drain with the policy that approves the software that runs now:

```
timp market drain https://YOUR_HOST:8788 --policy policy-old.json --private-key-file ~/.timp-keys/owner-key --wait
```

3. Build the files with the new images, restart as for a new price, and check:

```
timp market check https://YOUR_HOST:8788 --policy policy.json
```

## Move to another host

Drain, start the new machine with the same files, check it, buy one answer, then point the listing at it and change the address in `~/.timp-keys/keeper.json`:

```
timp market update ID https://NEW_HOST:8788 --private-key-file ~/.timp-keys/owner-key
```

The listing keeps its number, bond and paid time. If the old machine is dead, its unclaimed jobs are lost. Money that was already claimed is safe.

A listing keeps its model. To sell another model, leave and list again.

## Raise the bond

```
timp market raise ID --bond 250 --private-key-file ~/.timp-keys/owner-key
```

`250` is the new total. You pay the difference and a fee for it, which covers 30 days. If fewer than 29 days of your paid time are left, the command refuses: run `renew` first, or add `--pay-30-days` to pay the whole fee anyway. With a daily key, add `--owner 0xYourAddress`, because the bond is the owner's.

## Stay listed

```
timp market show ID --warn-days 5
timp market renew ID --private-key-file ~/.timp-keys/owner-key
```

The first command ends with an error code if the fee runs out within 5 days, so you can run it on a schedule.

## Use a daily key

Your owner key controls the bond and earnings. Keep it off your work computer by naming a second key for daily tasks:

```
timp market daily-key 0xDailyKeyAddress --private-key-file ~/.timp-keys/owner-key
```

The daily key can update and raise your listings. On a self-hosted machine that has `TIMP_MARKET_ADDRESS`, it can also drain, show earnings and revoke tokens. On Phala those three need the owner key. The daily key cannot take the bond or earnings. `none` in place of the address removes it.

## Leave

```
timp market drain https://YOUR_HOST:8788 --private-key-file ~/.timp-keys/owner-key --wait &&
timp market collect --private-key-file ~/.timp-keys/owner-key &&
timp market exit ID --private-key-file ~/.timp-keys/owner-key
```

Seven days later:

```
timp market withdraw ID --private-key-file ~/.timp-keys/owner-key
```

The whole bond comes back. The fee for the current 30 days does not.

## If your owner key is lost or stolen

**Lost:** the bond cannot be withdrawn and earnings cannot be collected. Start again with a new key.

**Stolen:** whoever moves the money first gets it. Collect to a new address, leave, and withdraw as soon as the seven days are over:

```
timp market collect --private-key-file ~/.timp-keys/owner-key --to 0xNewAddress
timp market exit ID --private-key-file ~/.timp-keys/owner-key
```

Seven days later:

```
timp market withdraw ID --private-key-file ~/.timp-keys/owner-key --to 0xNewAddress
```
