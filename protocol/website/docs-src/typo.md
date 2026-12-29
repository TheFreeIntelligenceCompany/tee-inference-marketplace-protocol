# Code with Typo

Typo is a coding agent that works in your terminal. It can use a model from the market: it starts the local proxy for you, shows what each answer cost, and shows your wallet.

![Typo fixes two failing tests using a private model from the market](../img/typo-session.png)

## What you need

- **Typo 0.1.54 or later.**
- **The `timp` command** and **`nvattest`**, from steps 1 and 2 of [Ask your first question](quickstart.html). Typo does not include them, so this needs Linux on x86-64.
- **USDC and a little ETH on Base.**

## 1. Install Typo

```
curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/typo/main/install.sh | sh
typo --version
```

If you already have it, run `typo update --self`.

## 2. Tell Typo where timp is

Use the path of the folder that you cloned `timp` into.

```
export TIMP_PYTHON="$HOME/tee-inference-marketplace-protocol/protocol/.venv/bin/python"
```

Add the line to your shell profile, such as `~/.bashrc`, to keep it.

## 3. Make and fund the wallet

```
typo timp setup
```

It shows the wallet address, a QR code and your balances. Send USDC and a little ETH to the address **on Base**. You can run `/timp setup` inside Typo too.

## 4. Start

```
typo --provider timp
```

Ask for something small first. The footer shows the cost of the newest answer, the total, and what is left in the wallet. Choose another model with `/model`.

## Settings

With nothing set, Typo uses Base and a market address and policy file that are built into that release of Typo. To use the policy file from this site, download [policy.json](../policy.json) and set both of these before you start Typo. Run them in the folder that holds the file.

```
export TIMP_MARKET_POLICY="$PWD/policy.json"
export TIMP_MARKET_ADDRESS=$(python3 -c 'import json; print(json.load(open("policy.json"))["market"])')
```

| Setting | Meaning |
| --- | --- |
| `TIMP_PYTHON` | Python of the folder where `timp` is installed |
| `TIMP_RPC_URL` | Your own node, in place of a public one |
| `TIMP_BUDGET_USD` | Most money locked in deposits at one time |
| `TIMP_PROXY_URL` and `TIMP_API_KEY` | Use a proxy that you started yourself with `timp up` |

## Get your money back

`typo timp withdraw` sends your USDC to another wallet. It asks you to type `withdraw` first. Deposits can only be closed after their two hours are over.

```
typo timp withdraw 0xYourAddress --dry-run
```
