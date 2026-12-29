# Launching a market

From nothing to the first sale. Do all of it on Base Sepolia first, then again on Base mainnet. Run the commands
from `protocol/`, on a computer with Foundry, Python 3.12 and this package (`pip install -e '.[dcap]'`).

Name the files after the chain, as below: `market-84532.json` for Base Sepolia and `market-8453.json` for Base mainnet.
In the same way keep a `market.env` and a policy file for each.

No value of the contracts can be changed after step 3. A correction means a new deployment, so stop at the first
check that fails.

## 1. Decide

| Value | Meaning | Limit |
| --- | --- | --- |
| `MIN_BOND_MICRO_USDC` | Smallest bond of a listing. 100 USDC is `100000000` | Above 0 |
| `LISTING_FEE_BPS` | Listing fee for 30 days, in hundredths of a percent of the bond | 1000 (10%) |
| `ANSWER_FEE_BPS` | Your share of each answer, in hundredths of a percent | 500 (5%) |
| `FEE_RECIPIENT` | Safe that receives both fees | A Safe on this chain |
| `BLOCKLIST_OWNER` | Safe that can block broken software. It can be the same one | A Safe on this chain |

## 2. Create the Safe

Create it at `https://app.safe.global` on the chain of the deployment. Use at least two owners and a threshold of
two, with the keys on different devices: with one key, a thief of that key takes the fees and can block all software.

**Check:** send a small amount of ETH to the Safe and back out with a Safe transaction. A Safe on another chain with
the same address does not count.

## 3. Deploy the contracts

    export RPC_URL=https://YOUR_NODE EXPECTED_CHAIN_ID=84532
    export TOKEN_ADDRESS=0x036CbD53842c5426634e7929541eC2318f3dCF7e
    export MIN_BOND_MICRO_USDC=... LISTING_FEE_BPS=... ANSWER_FEE_BPS=...
    export FEE_RECIPIENT=0x... BLOCKLIST_OWNER=0x... EXPECTED_SAFE_OWNER=0x...
    export DEPLOYMENT_OUT=deployments/market-84532.json
    read -rs PRIVATE_KEY && export PRIVATE_KEY
    scripts/deploy_market.sh --dry-run
    scripts/deploy_market.sh

On Base mainnet, `EXPECTED_CHAIN_ID` is 8453 and `TOKEN_ADDRESS` is `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`. The
script then asks you to type the chain ID. The key pays only for gas and has no rights afterwards.

**Check:** the dry run prints the fees in USDC and percent. After the deployment all three `..._confirmed` fields of
the record are `true`. Commit the record. If the script stops early, read the record before you run it again.

    timp market fees --rpc-url $RPC_URL --market 0xMARKET --contract 0xCONTRACT

**Check:** both lines name your Safe, with 0.00 USDC.

## 4. Release the images

Push the commit that you deployed to a branch, and let GitHub build both images from it:

    gh workflow run enclave-image.yml --ref YOUR_BRANCH

The run prints the digests. `timp-provider-gpu` is `TIMP_PROVIDER_IMAGE`; the Qwen4 build of `timp-vllm-verified` is
`VLLM_VERIFIED_IMAGE`. The rest of [MAINNET_RELEASE.md](../enclave/MAINNET_RELEASE.md) is about a single machine outside
the market. Copy `enclave/market.env.example` to `enclave/market.env` and write
the digests and labels into it. `TIMP_PROVIDER_ADDRESS` can be any address here: the policy accepts every one.

**Check:** the next step refuses digests that are still zero.

## 5. Write the policy

    (set -a; . enclave/market.env; python3 enclave/render_compose.py --market-policy \
      --deployment deployments/market-84532.json enclave/docker-compose.gpu-tdx.yml) > policy.json

The addresses come from the record. `platforms` and `gpus` are still empty, and no command accepts such a file. To learn
the values:

        "platforms": [{"mrtd": "...", "rtmr0": "...", "rtmr1": "...", "rtmr2": "..."}],
        "gpus": [{"hwmodel": "...", "driver_version": "...", "vbios_version": "..."}]

1. Write one platform with `mrtd`, `rtmr0`, `rtmr1` and `rtmr2` of 96 zeros each. For the GPU, write `hwmodel`,
   `driver_version` and `vbios_version` as NVIDIA's tools report them on the machine; `nvidia-smi -q` shows the last two.
2. Start one machine of your own (step 6), and run `timp market check`. It refuses the platform and prints the four values
   that the machine reports. Nothing has verified them at that point.
3. Compare them with a second machine of the same kind, or compute them from the dstack release. Then write them into
   the file in place of the zeros, and run the check again. Only now are Intel's and NVIDIA's signatures checked.

See [Publishing a policy](MARKET.md#publishing-a-policy).

    timp market software --policy policy.json --rpc-url $RPC_URL

**Check:** every line says `approved`. Keep each published policy file for ever, because blocking an entry later needs
the file that names it.

## 6. Start the first provider

Follow [Running a provider](MARKET.md#running-a-provider), with an address of your own as payee. Stop before `register`.

    export TIMP_RPC_URL=$RPC_URL TIMP_CONTRACT_ADDRESS=0xCONTRACT TIMP_MARKET_POLICY=policy.json
    timp market check https://HOST:8788
    timp chat --provider https://HOST:8788 --unlisted --model MODEL --private-key-file buyer-key "hello"

**Check:** the check passes, and the answer arrives with its cost.

## 7. Start the keeper

Follow [Getting paid](MARKET.md#getting-paid), with `TIMP_ALERT_WEBHOOK_URL` set. The job of step 6 is waiting.

    timp market earnings https://HOST:8788 --private-key-file key

**Check:** some minutes later, unsettled jobs are 0, lost jobs are 0, and the uncollected amount is the price of the
answer without your share. `timp market fees` shows the share.

## 8. Restart once

Before real buyers come, prove that a restart loses nothing:

    timp market drain https://HOST:8788 --private-key-file key --wait

Then restart the machine. **Check:** `timp market check` passes with the new keys, the keeper follows without a change
of its file, and a new `timp chat` is answered.

## 9. List, and buy as a stranger

    timp market register https://HOST:8788 --bond 100 --private-key-file key --dry-run
    timp market register https://HOST:8788 --bond 100 --private-key-file key
    timp chat --model MODEL --private-key-file buyer-key "hello"

**Check:** run the last command on another computer, with nothing but the package, the policy file, a key and
`TIMP_RPC_URL`.

    timp market check --all MODEL

**Check:** it names your listing as passed. Run it in a cron job: it exits with an error when no listing passes.

## 10. Publish

1. Start the indexer, with an alert webhook, and host `website/` next to its file. See [INDEXER.md](INDEXER.md).
   Run `python website/build.py` first: it writes the documentation pages, which git ignores.

       python -m timp.indexer --rpc-url $RPC_URL --deployment deployments/market-84532.json \
         --db market.db --out website/market.json --model MODEL

2. Merge the code to `master`, because the website links to it. The installation steps clone `master`.
3. Put the policy at `website/policy.json`. Publish it, the record of the contracts, the image digests and the commit together, at an address that only you
   can change. Providers need all four.
4. Practise [INCIDENT.md](INCIDENT.md) once on Base Sepolia, up to a blocked entry.

**Check:** the page shows your listing, and the commands on it work for somebody who has not read this file.

## Collecting the fees

    timp market fees --policy policy.json --contract 0xCONTRACT --rpc-url $RPC_URL

It prints the two transactions as `To`, `Value` and `Data`. Paste them into the Safe's transaction builder. Anybody can
send the first one; only the Safe can send the second one.
