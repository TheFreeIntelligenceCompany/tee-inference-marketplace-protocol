# Base Mainnet Release

Run the commands from `protocol/` on the `release/base-mainnet` branch.

## 1. Build the images

```bash
gh workflow run enclave-image.yml --ref release/base-mainnet
```

The run prints the pinned digests. Put them in `enclave/base-mainnet.env`: `timp-provider-gpu` is `TIMP_PROVIDER_IMAGE`, and the Qwen4 build of `timp-vllm-verified` is `VLLM_VERIFIED_IMAGE`. Set the two matching `TIMP_EXECUTION_*` labels as well.

## 2. Render the compose file

`TIMP_PROVIDER_ADDRESS` in `enclave/base-mainnet.env` is the address that receives the USDC.

```bash
(set -a; . enclave/base-mainnet.env; python3 enclave/render_compose.py enclave/docker-compose.gpu-tdx.yml) > compose.rendered.yml
```

Test the provider with these settings on a simulated H200 before paying for a real one. It covers payment, settlement and recovery, but not the model, GPU evidence or Intel signatures:

```bash
uv run python scripts/gpu_simulator.py --smoke
```

## 3. Deploy the H200 on Phala

Put `TIMP_RPC_URL` (a dedicated Base mainnet RPC), `TIMP_OUTBOX_TOKEN` and `HF_TOKEN` in a local file outside the repository. Phala encrypts them for the machine. An `h200.small` costs $5.50 an hour (December 2026).

`phala deploy` cannot create a GPU machine. Order it on Phala's page **Confidential GPU → Launch**, with Phala's own "Custom" template unchanged, SSH access off and no secrets. When it runs, put the release on it:

```bash
npx phala deploy --cvm-id timp-mainnet --compose compose.rendered.yml --env /path/to/secrets.env \
  --ephemeral-data-disk --confirm-data-wipe --no-pre-launch-script \
  --platform dstack-tdx --no-public-logs --no-public-sysinfo --public-tcbinfo
```

`--no-public-logs` matters: Phala publishes container logs by default. A new app gets a new URL. The meter, TLS and E2EE keys change at every start; clients take them from the hardware quote.

## 4. Record and apply the measurements

```bash
npx phala cvms attestation timp-mainnet --json > attestation.json
uv run --extra dcap python scripts/dump_enclave_pins.py \
  --enclave-url https://<app-id>-8788s.<gateway> \
  --provider-address <address> \
  --relay-url https://<relay-domain>/relay \
  --compose compose.rendered.yml \
  --attestation-json attestation.json
python3 scripts/apply_mainnet_pins.py --config deployments/base-mainnet-release.json
```

`dump_enclave_pins.py` checks the quote with Intel, and checks that the machine runs exactly `compose.rendered.yml`, before it writes anything. `apply_mainnet_pins.py` updates the SDK, installers, web chat, relay, Mac app and skill. Until it runs, those clients refuse to connect to mainnet because `RTMR0` to `RTMR3` are not set. Commit the result.

## 5. Publish the client package

The installers download `timp-protocol-v0.2.0.tar.gz` and refuse to install until `demo/setup.sh` carries its SHA-256. Do this in order, from the repository root.

1. Commit the measurements from step 4. Build the package from that commit. It must contain `protocol/uv.lock`, because setup runs `uv sync --locked`:

   ```bash
   (cd protocol && uv lock --check)
   git archive --format=tar.gz -o timp-protocol-v0.2.0.tar.gz HEAD protocol
   tar -tzf timp-protocol-v0.2.0.tar.gz | grep -x protocol/uv.lock
   shasum -a 256 timp-protocol-v0.2.0.tar.gz
   ```

2. Put the digest in `PROTOCOL_SHA256=""` in `demo/setup.sh`, copy that file over `skills/timp/scripts/setup.sh`, and commit both. A test checks that the two files are identical.

3. Upload the same tarball file:

   ```bash
   gh release create v0.2.0-timp timp-protocol-v0.2.0.tar.gz -R TheFreeIntelligenceCompany/nanocode-timp --latest=false --title "TIMP client v0.2.0"
   ```

4. Publish the `setup.sh` from step 2 only after the release exists. `v0.1.0` has none of the mainnet checks.

## 6. Start the keeper, then the relay and site

`dump_enclave_pins.py` prints the machine's `keeper.json` entry. Run the keeper with that file (`spec/MARKET.md`, "Getting paid"). Its environment needs `TIMP_RPC_URL`, `TIMP_CONTRACT_ADDRESS`, `TIMP_EXPECTED_CHAIN_ID=8453` and `TIMP_KEEPER_PRIVATE_KEY`.

The meter key and the TLS key are new at each start of the machine, so no client, release file or `keeper.json` holds them. The keeper follows restarts by itself. The deployment in section 3 has a key service and encrypted variables, so no market policy can approve it (a policy approves only a machine that starts empty). Its entry therefore holds `payee` and the five `measurements` from step 4:

```json
{"https://<app-id>-8788s.<gateway>": {
  "outbox_token": "<TIMP_OUTBOX_TOKEN>",
  "payee": "0xYourProviderAddress",
  "measurements": {"mrtd": "…", "rtmr0": "…", "rtmr1": "…", "rtmr2": "…", "rtmr3": "…"}
}}
```

At its start, and when the machine shows another TLS key (at most once a minute), the keeper has Intel verify the machine against these values, takes the meter and TLS key from the verified report, and sends the outbox token only to that machine. Jobs that the meter of an earlier start signed are still settled, if the machine kept its disk. Run step 4 again and replace `measurements` only when you deploy another image, compose file or instance type. A list of values per register accepts the old and the new machine during such a change. The keeper needs the extra `dcap`.

Fund the keeper address with Base ETH first. It refuses to start with none and reports `low_gas` below 0.001 ETH. Run one paid request and confirm its settlement before publishing `demo/` to GitHub Pages.
