# Plan: Freepi Private Inference API (2026-12-12)

An OpenRouter-style website for the TIMP inference market. A developer signs in, creates an API key, buys credits, and calls an OpenAI-compatible address. The request runs on sealed hardware (Intel TDX) from the market. The developer never installs anything and never needs a crypto wallet.

Mockups: `index.html` in this folder (screenshots in `shots/`). Status: design only. Nothing is built or deployed.

## The product in one picture

```
developer's OpenAI client
        │  API key
        ▼
   GATEWAY (new)            checks the key and the credit balance,
        │                   then makes the request as a TIMP buyer
        ▼
   sealed hardware provider (exists: Phala Intel TDX, DeepSeek V4.1 Flash)
        │
        ▼
   keeper pays the provider in USDC on Base, in batches (exists)

   WEBSITE (new): Home · Models · Dashboard
```

The gateway is the hosted, many-user version of the `timp up` local proxy. Today `timp up` serves one person with one token on their own computer. The gateway serves many people, each with their own key and credit balance, and pays the providers from one Freepi wallet.

## What already exists in this repository

| Need | Existing piece |
|---|---|
| OpenAI-compatible `/v1/models` and `/v1/chat/completions`, with streaming | `_AutoPilotProxyHandler` in `protocol/timp/cli.py` |
| Find providers, check the hardware proof, open a payment channel, send the request, verify the receipt | `TimpClient` in `protocol/timp/client.py` |
| The cost of each request | `ChatResult.charge_micro_usdc`, also sent as the `x-timp-charge` header |
| The most a request can cost, known before it runs | `compute_worst_case_ceiling` (used in `client.py`) |
| Safe retries without double charging | `Idempotency-Key` header, already handled by the proxy |
| "Out of money" error | The proxy already returns HTTP 402 |
| List of models, prices and hardware measurements | Signed provider list, `protocol/deployments/base-sepolia-registry.json` |
| Paying providers on chain | Keeper (`protocol/keeper/`) and the `DeliveryChannel` contract on Base Sepolia |
| A live provider | `phala-tdx-base-sepolia-1`, one model, $0.50 in and $1.50 out per 1M tokens |

## What is missing

1. **Gateway.** Per-user API keys, a credit balance per user, and a usage record per request.
2. **Website.** Three pages: Home, Models, Dashboard.
3. **Card payments.** Buying credits.
4. **Real money on the market side.** The market runs on a test network today (Base Sepolia, test USDC).

## Build steps

### Step 1. Gateway (this repository, Python)

Add `protocol/timp/gateway.py`. It reuses the request handling in `cli.py` and changes three things:

- **Key check.** Replace the single bearer token with a lookup of the API key (stored as a hash).
- **Credit check.** Before the request, reserve the worst-case cost against the user's balance. If the balance is too low, return 402. After the request, charge the real cost and release the rest.
- **Usage row.** Save time, key, model, token counts, cost and job ID. Never save the prompt or the answer.

Storage is three SQLite tables: `api_keys`, `credit_ledger`, `usage`. The repository already uses SQLite for its journals. Credits are whole numbers of micro-dollars, the same unit the protocol uses for USDC.

The website needs three account endpoints on the gateway: get the account (balance, keys, recent usage), create a key, revoke a key. The website's server calls them with a service token and the signed-in user's ID.

Done when one test passes: a key with no credit gets 402, and a key with credit gets an answer and its balance drops by exactly the charge.

### Step 2. Website (three pages)

- **Home.** What it is, the two lines of code to change, the model and price, and who can see prompts.
- **Models.** Built from the signed provider list. The server checks the list's signature before showing it.
- **Dashboard.** One page: credit balance, API keys, activity. It has three states: new account, in use, and out of credits.

Sign-in reuses Freepi's existing sign-in if the pages live on freepi.ai (open decision 2).

### Step 3. Preview launch

Launch on today's test network. Each new account gets a small free credit (amount TBD). The "Add credits" button stays hidden. This proves the full path, from sign-in to a private answer, with real users before any money moves.

### Step 4. Paid launch

- Stripe Checkout for buying credits. A Stripe webhook adds a row to `credit_ledger`.
- Deploy the `DeliveryChannel` contract to Base (the real network) and fund the gateway's wallet with real USDC.
- Decide the fee (open decision 3).

### Step 5. Gateway inside sealed hardware (if chosen, see open decision 1)

Package the gateway the way the provider is packaged today (`protocol/enclave/`, reproducible image, Phala dstack). Publish its hardware proof. The website and the billing records stay on a normal server and receive only token counts and costs.

## Left out on purpose

| Left out | Add it when |
|---|---|
| Chat playground on this site | Not planned. It belongs in Bots (owner decision, 2026-12-11). Bots can use an API key from this product. |
| Teams and organizations | A customer asks to share a balance |
| Spending limits per key | Someone leaks a key or asks for it |
| Automatic top-up | Users run out mid-job often enough to complain |
| Usage charts | The activity table is no longer enough |
| A separate docs site | The quickstart and FAQ on the home page stop answering questions |
| Choosing a provider per request | A model has several providers with real differences |
| Paying with crypto | Asked for. `timp up` already covers people who want to pay from their own wallet. |
| Postgres | A second gateway instance is needed. One process with SQLite is enough for the preview. |

## Open decisions

1. **Can Freepi see prompts?** A hosted gateway receives each prompt before passing it to the sealed hardware.
   - (a) Run the gateway in sealed hardware too. "We can't read your prompts" is then true and checkable. More work (step 5). The mockups are drawn this way. **Recommended**, because privacy is the whole reason to pick this over OpenRouter.
   - (b) Run the gateway on a normal server. Fastest. The copy must then say "we pass your prompt on and do not store it", and people who want no trust in Freepi use `timp up` on their own computer.
2. **Where does the site live?**
   - (a) Inside freepi.ai, as the Private Inference product. Reuses sign-in, header and brand. The mockups are drawn this way. **Recommended.**
   - (b) A separate site with its own name and domain.
3. **How does Freepi earn money?** A fee when credits are bought, a markup on the token price, or none during the preview. TBD. The mockups show the provider's price and "Fee: TBD".
4. **Preview first, or wait for real money?** Recommended: preview first (step 3), then paid (step 4).

## Risks found in the code

- **One provider, one model.** If the Phala machine is down, the whole API is down. The models page will have one row.
- **The local proxy was written for one user.** It uses Python's built-in threaded HTTP server. That is enough for a preview. It needs a load test before a paid launch.
- **Free credit invites abuse.** Keep the free amount small and require a real sign-in.
- **The gateway's wallet holds the money for everyone's requests.** Its key needs the same care as any payment key, and the balance needs an alert when it runs low.
- **An API address is not chosen.** `https://private.freepi.ai/v1` in the mockups is a proposal.
- **Context length is not published** in the provider list, so the models page cannot show it yet.
