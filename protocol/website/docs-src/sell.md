# List a machine

You run a model on your machine, buyers pay for its answers, and you are paid in USDC. Anybody can list. Buyers' programs use your machine only if it passes their [checks](checks.html).

**The policy file on this site accepts machines on Phala.** So [rent your GPU on Phala](phala.html). A machine that you host yourself needs its own policy file, and it sells only to buyers who choose to use that file. See [Self-hosted machine](#self-hosted-machine-with-your-own-policy).

**Get your processor added first.** The policy file on this site names each processor that it accepts, and Typo uses the same list. `timp market check` prints the ID of yours if it is not on the list. Send that ID in a [GitHub issue](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/issues) before you post a bond.

## What you need

- **A machine.** A Phala GPU machine with Intel TDX and an NVIDIA H200. The provider software is set up for one H200.
- **A computer to manage it from**, with `timp` and `nvattest`. Do steps 1 and 2 of [Ask your first question](quickstart.html) there.
- **Money.** A bond and a listing fee in USDC, and ETH for gas, on Base.

## 1. Get the files

Download [policy.json](../policy.json) into the `protocol` folder of the repository. Your software must match it to the letter, so use the version of the repository that the policy was made from. `timp market check` tells you the first line that differs.

This command shows the two software images that the policy approves. An **image** is a packaged program, named by a fingerprint.

```
grep -o 'ghcr\.io/[^\\" ]*@sha256:[0-9a-f]*' policy.json | sort -u
```

## 2. Write your settings

Run this in the `protocol` folder. The owner key is the file that controls your bond and earnings. It stays outside the folder that you cloned.

```
cp enclave/market.env.example my-provider.env
timp key new ~/.timp-keys/owner-key
```

Edit `my-provider.env`:

- `TIMP_PROVIDER_IMAGE`: the `timp-provider-gpu` image from step 1.
- `VLLM_VERIFIED_IMAGE`: the `timp-vllm-verified` image.
- `TIMP_EXECUTION_ATTESTATION_REF`: `0x` and the 64 characters after `sha256:` of the provider image.
- `TIMP_EXECUTION_RUNTIME_ID`: the same for the `timp-vllm-verified` image.
- `TIMP_PROVIDER_ADDRESS`: the address that `timp key new` printed. Earnings go there.
- `TIMP_RATES`: your four prices in millionths of a USDC for a million tokens, in the order input, cached input, output, reasoning. No spaces. `300000,60000,1200000,1200000` means 0.30, 0.06, 1.20 and 1.20 USDC.

## 3. Start the machine on Phala

Follow [Rent a GPU on Phala](phala.html). It builds the files, starts the machine and checks it. Then come back to step 4.

## 4. Buy one answer

The test buyer needs its own key.

```
timp key new ~/.timp-keys/buyer-key
```

Send a few USDC and a little ETH **on Base** to the address that it prints. When they have arrived, buy one answer. On Phala, put your machine's address, `https://APP_ID-8788s.GATEWAY`, in place of `https://YOUR_HOST:8788`, here and on the pages that follow.

```
export TIMP_RPC_URL=https://YOUR_NODE TIMP_MARKET_POLICY=policy.json
timp chat --provider https://YOUR_HOST:8788 --unlisted --model MODEL --private-key-file ~/.timp-keys/buyer-key "hello"
```

It should print an answer and its cost.

## 5. Post the bond and list

The **bond** is locked while you are listed. The **listing fee** is a share of the bond, paid for every 30 days. Your owner key pays both, so first send it the USDC and a little ETH **on Base**. This prints its address:

```
timp key address ~/.timp-keys/owner-key
```

A dry run shows both amounts and sends nothing. It ends with an error if the owner key has too little USDC.

```
timp market register https://YOUR_HOST:8788 --bond 100 --private-key-file ~/.timp-keys/owner-key --dry-run
```

This one pays:

```
timp market register https://YOUR_HOST:8788 --bond 100 --private-key-file ~/.timp-keys/owner-key
```

A larger bond brings new buyers to you sooner. You should see `Done on chain` with your listing number.

## 6. Start your keeper now

A finished answer is money only after a keeper claims it, within two hours at most. [Start the keeper](keeper.html).

## Self-hosted machine, with your own policy

The policy file on this site refuses a self-hosted machine. You write a policy file for it, with `enclave/render_compose.py --market-policy` as the [market specification](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/market-beta-1/protocol/spec/MARKET.md) describes, and buyers must choose to use it.

You need a server with Intel TDX and an NVIDIA GPU in confidential-computing mode, dstack 0.6.3 or later, and port 8788 open to the internet. Do steps 1 and 2 above, then build the configuration:

```
set -a; . ./my-provider.env; set +a
export TIMP_CHAIN_ID=$(python3 -c 'import json; print(json.load(open("policy.json"))["chain_id"])')
export TIMP_CONTRACT_ADDRESS=$(python3 -c 'import json; print(json.load(open("policy.json"))["contract"])')
python3 enclave/render_compose.py --market enclave/docker-compose.gpu-tdx.yml > app-compose.json
```

It prints your prices in USDC. Read them before you go on.

Make a token that your machine and your keeper share:

```
mkdir -p ~/.timp-keys && chmod 700 ~/.timp-keys
openssl rand -hex 32
```

Write `~/.timp-keys/user-config.json` with that token and your node's address. The market address is the `market` value in `policy.json`.

```
{"TIMP_RPC_URL": "https://YOUR_NODE",
 "TIMP_OUTBOX_TOKEN": "YOUR_TOKEN",
 "TIMP_MARKET_ADDRESS": "MARKET_FROM_POLICY"}
```

On your dstack host, put the name of its system image and the GPU slot from `lsgpu` into this command:

```
./vmm-cli.py deploy --name timp-provider --image dstack-0.6.7 --compose app-compose.json \
  --user-config ~/.timp-keys/user-config.json --vcpu 16 --memory 128G --disk 200G \
  --gpu SLOT --port tcp:0.0.0.0:8788:8788
./vmm-cli.py logs VM_ID -f
```

The model is downloaded at every start, so wait. The sizes are a starting point. Your machine's address is `https://YOUR_HOST:8788`. Check it against your own policy file:

```
export TIMP_RPC_URL=https://YOUR_NODE TIMP_MARKET_POLICY=my-policy.json
timp market check https://YOUR_HOST:8788
```

`check` should say that the machine passed. Then do steps 4 to 6 with your own policy file.
