# Ask your first question

You install the `timp` command, make a key, put a little money on it, and ask.

## Before you start

- **Linux on an x86-64 processor, or a Mac with Apple silicon.** On Base, your computer checks the provider's GPU with NVIDIA's `nvattest` program.
- **Python 3.12 or 3.13**, `git`, and `sudo` rights to install `nvattest`. Check with `python3 --version`. Some systems, Debian 12 among them, come with an older Python.
- **USDC and a little ETH on Base.** USDC pays for answers. ETH pays the network fee, called gas.

## 1. Install timp

```
git clone -b market-beta-1 https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol
cd tee-inference-marketplace-protocol/protocol
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dcap]'
```

You should be able to run `timp --help` and see a list of commands. In a new terminal, run `. .venv/bin/activate` in this folder again.

## 2. Install NVIDIA's verifier

`nvattest` checks NVIDIA's signature on the GPU report.

### On Linux

The package names are those of Debian 12. On another Linux, install the same libraries with its package manager.

```
sudo apt-get update
sudo apt-get install -y ca-certificates curl xz-utils python3-venv libcurl4 libssl3 libxml2 libxmlsec1 libxmlsec1-openssl
curl -fsSLo libnvat.tar.xz https://developer.download.nvidia.com/compute/nvat/redist/libnvat/linux-x86_64/libnvat-linux-x86_64-2.1.0.1795211591-archive.tar.xz &&
echo "d0ba170ab0c1df8ca6fb79090a8f0ba4875744d8dbc82bca05ef1b2d52f99030  libnvat.tar.xz" | sha256sum -c - &&
mkdir -p nvat &&
tar -xJf libnvat.tar.xz --strip-components=1 -C nvat &&
sudo cp nvat/bin/nvattest /usr/local/bin/ &&
sudo cp -a nvat/lib/libnvat.so* /usr/local/lib/ &&
sudo ldconfig &&
nvattest version
```

The `sha256sum` line should say `OK`, and the last line should print a version. If a step fails, the steps after it do not run.

### On a Mac

NVIDIA publishes the program for Linux only, so this script builds it from NVIDIA's source code. It needs Apple's command line tools (`xcode-select --install`). It checks the source code and tools that it downloads against fingerprints in the repository. The Rust packages of one library are fetched by Cargo, which starts from the lock file in the repository. The script works in `~/tmp/nvattest-mac`, which must be empty or left by this script.

```
scripts/nvattest-macos/build.sh &&
sudo mkdir -p /usr/local/bin &&
sudo cp ~/tmp/nvattest-mac/nvattest /usr/local/bin/ &&
nvattest version
```

The last line should print a version.

## 3. Get the policy file

Download [policy.json](../policy.json) into the folder where you run the commands. It names the market, the payment contract and the chain, so you do not have to.

## 4. Make a key

A key is a file that controls your money. Keep it private, outside the folder that you cloned.

```
timp key new ~/.timp-keys/key
```

It prints an address that starts with `0x`. Send a few USDC and a little ETH to that address **on Base**.

## 5. Point timp at the market

`TIMP_RPC_URL` is the address of a **node**, a server that answers questions about the blockchain. This one is public. A node that you trust is better.

```
export TIMP_RPC_URL=https://mainnet.base.org
export TIMP_MARKET_POLICY=policy.json
timp status --private-key-file ~/.timp-keys/key
```

You should see your address, `Chain ID: 8453`, and your ETH and USDC balances.

## 6. Ask

A provider sells one model. This prints the names of the models in your policy.

```
python3 -c 'import json; print(*json.load(open("policy.json"))["models"], sep="\n")'
```

Put one of the names in place of `MODEL`.

```
timp chat --model MODEL --private-key-file ~/.timp-keys/key "Explain a hash in two sentences."
```

The first request takes longer, because `timp` searches the market and checks machines. It then says that it made a deposit, prints the answer, and prints what it cost.

By default at most 1 USD is locked in deposits at one time. Expired remainders under 0.01 USD are not counted. Unused money can be taken back about two hours after the deposit:

```
timp reclaim --private-key-file ~/.timp-keys/key
```

Next: [deposits, prices and refunds](payments.html), or [what gets checked](checks.html).
