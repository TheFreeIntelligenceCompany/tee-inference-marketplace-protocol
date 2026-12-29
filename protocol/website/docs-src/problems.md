# When something goes wrong

## Installing and starting

| What you see | What to do |
| --- | --- |
| `needs NVIDIA's nvattest on PATH` | Do step 2 of [Ask your first question](quickstart.html) |
| `the open market needs dcap-qvl` | Run `pip install -e '.[dcap]'` in the `protocol` folder |
| `missing settings:` | The message names every setting that is missing. See [settings](commands.html#settings) |
| `differs from the market policy's` | A setting disagrees with the policy file. Remove the setting |
| `timp: command not found` | Run `. .venv/bin/activate` in the `protocol` folder |
| Typo says that `timp` is not installed | Set `TIMP_PYTHON`, see [Code with Typo](typo.html) |

## Asking

| What happens | What to do |
| --- | --- |
| No provider passes | See which check fails with the command below. Listings change, so try again later |
| Not enough money | Run `timp status`. Add USDC or ETH, or take back deposits with `timp reclaim` |
| Requests are refused after many in a day | You reached `TIMP_DAILY_USD`. Raise it, or wait |
| The answer was lost | `timp chat` prints a command with `--idempotency-key`. Run it: you do not pay twice |
| `authorization_expired` | Your node reports the request as not paid. First repeat it with the same key on a node that you trust. A new idempotency key is a new purchase: if the old one was paid after all, you pay twice |
| `provider_busy` | Try again. With an idempotency key this is safe |
| The answer stops with `length` | It hit the token or time limit. Ask for less, or raise `--max-tokens` |
| A deposit is stuck when gas is expensive | Wait, or replace the transaction from a wallet program. No money is lost |

```
timp market check --all MODEL
```

## Selling

| What happens | What to do |
| --- | --- |
| `check` says that a compose line differs | Your software or settings are not the approved ones. Build again with the matching version and images |
| `check` refuses the platform or processor | The policy does not list your machine. Ask the policy's author |
| `check` says that the price is not the listed one | Run `timp market update` after a price change |
| A digest is still all zeros | Fill in both images and both matching labels in `my-provider.env` |
| Unpaid jobs do not go down | Look at the keeper: is it running, and does its wallet have ETH? |
| Listing expired | Run `timp market renew ID`. A listing can be removed 14 days after it expires |

## A key has leaked

Whoever has the key can move the USDC and ETH of its address. Act now, in this order, with `TIMP_RPC_URL` and `TIMP_MARKET_POLICY` set.

1. Stop `timp up` and every program that uses the key.
2. Make a new key.

```
timp key new ~/.timp-keys/new-key
```

3. Send the USDC to the address that it printed. `0xNewAddress` below is that address. Leave the ETH for now: it pays the gas of the next steps.

```
timp withdraw 0xNewAddress --private-key-file ~/.timp-keys/key
```

4. Deposits that are still open can only return to the old address. At most two hours later, take them back and send them on:

```
timp reclaim --all-contracts --private-key-file ~/.timp-keys/key &&
timp withdraw 0xNewAddress --private-key-file ~/.timp-keys/key
```

Repeat step 4 until `timp status --private-key-file ~/.timp-keys/key` shows no deposit and no USDC.

5. Move the remaining ETH with a wallet program.

If your files leaked too, give the new key a new wallet file and reader key in every command: `--db ~/.timp/new-wallet.db --reader-key-file ~/.timp/new-reader.key`. Whoever has the old reader key can still open the old answers.

For a provider's owner key, see [Change, move or leave](operate.html#if-your-owner-key-is-lost-or-stolen).
