# Rent a GPU on Phala

Phala Cloud rents confidential machines with GPUs. The policy file on this site accepts them. Phala adds its own key service and network gateway, so a buyer with another policy accepts your machine only if that policy approves Phala.

## Before you pay

- A policy that approves Phala lists the **processor IDs** that it accepts. A machine on another processor is refused. Run the check in step 4 before you post a bond, and ask the author of the policy to add your processor if it is refused.
- A new Phala account may not be allowed to create GPU machines. Ask Phala to raise the account's level.
- You need Phala's command line, run here as `npx phala`, which needs Node.js. Sign it in with your Phala Cloud API key.

## 1. Build the files

Do steps 1 and 2 of [List a machine](sell.html). Then, in the `protocol` folder:

```
set -a; . ./my-provider.env; set +a
export TIMP_CHAIN_ID=$(python3 -c 'import json; print(json.load(open("policy.json"))["chain_id"])')
export TIMP_CONTRACT_ADDRESS=$(python3 -c 'import json; print(json.load(open("policy.json"))["contract"])')
python3 enclave/render_compose.py enclave/docker-compose.gpu-tdx.yml > compose.phala.yml
```

This is without `--market`. Make a token that your machine and your keeper share:

```
mkdir -p ~/.timp-keys && chmod 700 ~/.timp-keys
openssl rand -hex 32
```

Write `~/.timp-keys/secrets.env` with your node, that token, and a Hugging Face token for the model download:

```
TIMP_RPC_URL=https://YOUR_NODE
TIMP_OUTBOX_TOKEN=YOUR_TOKEN
HF_TOKEN=YOUR_HUGGING_FACE_TOKEN
```

## 2. Order the machine

Phala's command line cannot create a GPU machine. In Phala's web console, open **Confidential GPU**, then **Launch**. Pick Phala's "Custom" template and leave it unchanged. Turn SSH access off and add no secrets. Wait until the machine runs.

## 3. Put your software on it

This erases the machine's disk. `NAME` is the machine's name in Phala.

```
npx phala deploy --cvm-id NAME --compose compose.phala.yml --env ~/.timp-keys/secrets.env \
  --ephemeral-data-disk --confirm-data-wipe --no-pre-launch-script \
  --platform dstack-tdx --no-public-logs --no-public-sysinfo --public-tcbinfo
npx phala cvms start NAME
```

If the machine runs already, skip `start`. It downloads and loads the model at every start, which took 14 to 22 minutes on an H200 with a 35 billion parameter model.

If `npx phala cvms get NAME` reports `error`, read the start log and restart:

```
npx phala logs --cvm-id NAME --serial
npx phala cvms restart NAME
```

## 4. Check it

Your machine's address is `https://APP_ID-8788s.GATEWAY`, with the app ID and gateway that Phala shows. Keep the `s` after `8788`: it lets your encrypted connection reach the machine itself.

```
export TIMP_RPC_URL=https://YOUR_NODE TIMP_MARKET_POLICY=policy.json
timp market check https://APP_ID-8788s.GATEWAY
```

`check` should say that the machine passed. Continue with steps 4 to 6 of [List a machine](sell.html), with this address.

On Phala the machine cannot be told the market address. So `drain`, `earnings` and `revoke-token` need your owner key. A daily key cannot use them.
