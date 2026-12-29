# Commands and settings

Add `--help` to any command to see all of its options. `ID` is a listing number.

## Buying

| Command | What it does |
| --- | --- |
| `timp key new ~/.timp-keys/key` | Make a new key file |
| `timp key address ~/.timp-keys/key` | Show the address of a key file |
| `timp chat --model MODEL "hello"` | Ask one question |
| `timp up` | Start the local proxy |
| `timp models` | List models and prices |
| `timp status` | Show balances and deposits |
| `timp reclaim` | Take back unused deposits |
| `timp withdraw 0xAddress` | Send your USDC to another address |
| `timp export` | Print every job as CSV |
| `timp mcp` | Offer the market to AI tools that speak MCP, a plug-in standard |

All of them except `timp key` need your key: add `--private-key-file ~/.timp-keys/key`.

## Selling

| Command | What it does |
| --- | --- |
| `timp market list MODEL` | Show listings and prices. Not checked |
| `timp market show ID` | Show one listing |
| `timp market mine --owner 0xAddress` | Show your listings and what to do next |
| `timp market check https://HOST:8788` | Check a machine's identity and software. It does not compare it with a listing or test the model |
| `timp market check --all MODEL` | Check every current listing of a model |
| `timp market register https://HOST:8788 --bond 100` | List a machine |
| `timp market update ID https://HOST:8788` | Change a listing to match the machine |
| `timp market renew ID` | Pay for 30 more days |
| `timp market raise ID --bond 250` | Raise the bond to a new total |
| `timp market earnings https://HOST:8788` | Show unclaimed and lost jobs, and what you can collect |
| `timp market collect` | Move earnings to your wallet |
| `timp market drain https://HOST:8788` | Stop new work before a restart |
| `timp market revoke-token https://HOST:8788 --token-file FILE` | End one keeper's access |
| `timp market daily-key 0xAddress` | Name a key for daily tasks |
| `timp market exit ID` | Leave the market |
| `timp market withdraw ID` | Take the bond back, 7 days later |
| `timp market prune ID` | Remove a listing that expired more than 14 days ago |
| `timp market software` | Show what the policy approves and what is blocked |
| `timp market fees` | Show the creator's fees that wait |

Commands that sign need `--private-key-file`.

## Settings

A policy file that names the market, the payment contract and the chain sets all three for `timp`. You then need only `TIMP_RPC_URL`, `TIMP_MARKET_POLICY` and your key. The keeper also needs `TIMP_CONTRACT_ADDRESS`.

| Setting | Meaning |
| --- | --- |
| `TIMP_RPC_URL` or `--rpc-url` | Address of a blockchain node |
| `TIMP_MARKET_POLICY` or `--market-policy` | Your policy file. `timp market` commands also take `--policy` |
| `TIMP_BUYER_PRIVATE_KEY` | Your key, in place of `--private-key-file` |
| `TIMP_MARKET_ADDRESS` or `--market` | Market contract, only if the policy does not name it |
| `TIMP_CONTRACT_ADDRESS` or `--contract` | Payment contract, for the keeper or if there is no policy |
| `TIMP_EXPECTED_CHAIN_ID` | Refuse a node of another chain. Base is 8453 |
| `TIMP_CONFIRMATIONS` | Blocks to wait after a deposit. Default 2. The Docker keeper also reads it, default 15. `python -m timp.keeper` takes `--confirmations` instead, default 15 |
| `TIMP_BUDGET_USD`, `TIMP_DAILY_USD` | Money limits, see [payments](payments.html) |
| `TIMP_MAX_PRICE_PER_1M_USD` | Highest price for a million tokens. Default 100 |
| `TIMP_MAX_FEE_PER_GAS_GWEI`, `TIMP_MAX_TX_FEE_ETH` | Gas limits. Defaults 5 and 0.002 |
| `TIMP_PROXY_TOKEN` | API key of your proxy |
| `TIMP_PROXY_ALLOW_ORIGIN` | Web pages that may use your proxy |
| `TIMP_DB_PATH` or `--db` | Wallet file. Default `~/.timp/wallet.db` |
| `TIMP_READER_PRIVATE_KEY` or `--reader-key-file` | Key that opens your stored answers. Default `~/.timp/reader.key` |
| `TIMP_KEEPER_PRIVATE_KEY` | The keeper's key |
| `TIMP_ALERT_WEBHOOK_URL` | Where alerts go |

`timp up` also takes `--port` (default 8787), `--bearer-token-file`, `--allow-origin` and `--no-auto-reclaim`. `timp chat` also takes `--stream`, `--max-tokens`, `--system`, `--provider`, `--idempotency-key` and `--json`.
