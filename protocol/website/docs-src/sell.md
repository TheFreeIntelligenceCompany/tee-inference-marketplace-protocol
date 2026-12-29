# List a machine

You run a model on your machine, buyers pay for its answers, and you are paid in USDC. Anybody can list. Buyers' programs use your machine only if it passes their [checks](checks.html).

**Get your processor added first.** The policy file on this site names each processor that it accepts, and Typo uses the same list. `timp market check` prints the ID of yours if it is not on the list. Send that ID in a [GitHub issue](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/issues) before you post a bond.

## What you need

- **Hardware.** A server with Intel TDX and an NVIDIA GPU in confidential-computing mode. The provider software is set up for one H200. No server? [Rent one on Phala](phala.html).
- **System.** dstack 0.6.3 or later, the software that runs confidential machines, and port 8788 open to the internet.
- **A computer to manage it from**, with `timp` and `nvattest`. Do steps 1 and 2 of [Ask your first question](quickstart.html) there.
- **Money.** A bond and a listing fee in USDC, and ETH for gas, on Base.

## 1. Get the files

Download [policy.json](../policy.json) into the `protocol` folder of the repository. Your software must match it to the letter, so use the version of the repository that the policy was made from. `timp market check` tells you the first line that differs.

This command shows the two software images that the policy approves. An **image** is a packaged program, named by a fingerprint.

```
grep -o 'ghcr\.io/[^\\" ]*@sha256:[0-9a-f]*' policy.json | sort -u
```

## 2. Write your settings

Run this in the `protocol` folder.

```
cp enclave/market.env.example my-provider.env
timp key new owner-key
```

Edit `my-provider.env`:

- `TIMP_PROVIDER_IMAGE`: the `timp-provider-gpu` image from step 1.
- `VLLM_VERIFIED_IMAGE`: the `timp-vllm-verified` image.
- `TIMP_EXECUTION_ATTESTATION_REF`: `0x` and the 64 characters after `sha256:` of the provider image.
- `TIMP_EXECUTION_RUNTIME_ID`: the same for the `timp-vllm-verified` image.
- `TIMP_PROVIDER_ADDRESS`: the address that `timp key new` printed. Earnings go there.
- `TIMP_RATES`: your four prices in millionths of a USDC for a million tokens, in the order input, cached input, output, reasoning. No spaces. `300000,60000,1200000,1200000` means 0.30, 0.06, 1.20 and 1.20 USDC.

## 3. Build the machine's configuration

```
set -a; . ./my-provider.env; set +a
export TIMP_CHAIN_ID=$(python3 -c 'import json; print(json.load(open("policy.json"))["chain_id"])')
export TIMP_CONTRACT_ADDRESS=$(python3 -c 'import json; print(json.load(open("policy.json"))["contract"])')
python3 enclave/render_compose.py --market enclave/docker-compose.gpu-tdx.yml > app-compose.json
```

It prints your prices in USDC. Read them before you go on.

## 4. Start the machine

Make two secrets: a token that your machine and your keeper share, and your node's address.

```
openssl rand -hex 32
```

Write `user-config.json`. The market address is the `market` value in `policy.json`.

```
{"TIMP_RPC_URL": "https://YOUR_NODE",
 "TIMP_OUTBOX_TOKEN": "YOUR_TOKEN",
 "TIMP_MARKET_ADDRESS": "MARKET_FROM_POLICY"}
```

On your own dstack host, put the name of its system image and the GPU slot from `lsgpu` into this command:

```
./vmm-cli.py deploy --name timp-provider --image dstack-0.6.7 --compose app-compose.json \
  --user-config user-config.json --vcpu 16 --memory 128G --disk 200G \
  --gpu SLOT --port tcp:0.0.0.0:8788:8788
./vmm-cli.py logs VM_ID -f
```

The model is downloaded at every start, so wait. The sizes are a starting point. Your machine's address is `https://YOUR_HOST:8788`.

## 5. Check it, and buy one answer

The test buyer needs its own key with a few USDC and a little ETH.

```
export TIMP_RPC_URL=https://YOUR_NODE TIMP_MARKET_POLICY=policy.json
timp market check https://YOUR_HOST:8788
timp key new buyer-key
timp chat --provider https://YOUR_HOST:8788 --unlisted --model MODEL --private-key-file buyer-key "hello"
```

`check` should say that the machine passed. `chat` should print an answer and its cost.

## 6. Post the bond and list

The **bond** is locked while you are listed. The **listing fee** is a share of the bond, paid for every 30 days. A dry run shows both numbers and sends nothing.

```
timp market register https://YOUR_HOST:8788 --bond 100 --private-key-file owner-key --dry-run
timp market register https://YOUR_HOST:8788 --bond 100 --private-key-file owner-key
```

A larger bond brings new buyers to you sooner. You should see `Done on chain` with your listing number.

## 7. Start your keeper now

A finished answer is money only after a keeper claims it, within two hours at most. [Start the keeper](keeper.html).
