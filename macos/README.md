# TIMP Private Chat (macOS)

Native SwiftUI macOS 14+ app for end-to-end encrypted, hardware-attested private chat with the live **Phala Intel TDX + NVIDIA H200** TIMP enclave (`Jaython/Qwen4-35B-A3B-FP8-Uncensored`) on **Base Sepolia**.

## Features

- **Native Swift Hardware TEE Verification (zero external dependencies)**:
  - Connects directly to the Phala enclave, extracts the live X.509 `SubjectPublicKeyInfo` ASN.1 DER from the TLS handshake, and verifies its SHA-256 against the pinned TLS SPKI (`0x636781c7...`).
  - Parses the live Intel TDX v4/v5 binary quote (`/v1/attestation?nonce=...`) to verify `MRTD`, `RTMR0`–`RTMR3`, `report_data`, `e2ee_x25519_pubkey`, and NVIDIA H200 Confidential Computing nonce binding.
- **Base Sepolia Wallet & Channel Management**:
  - Live native JSON-RPC reads for Wallet ETH, USDC (`balanceOf`), and `DeliveryChannel` withdrawable credit (`credit`).
  - One-click **Drip Faucet** (`https://timp-sepolia-faucet.vercel.app/drip`), **Deposit** (fund a `DeliveryChannel`), and **Withdraw** (close expired channels & reclaim unused USDC).
- **Local Verifying OpenAI Proxy (`127.0.0.1:8787`)**:
  - Toggle switch to start/stop the local TIMP verifying proxy (`http://127.0.0.1:8787/v1`) with one-click URL and `curl` copy for use in any OpenAI-compatible SDK or coding agent.
- **Private Local-Only Chat**:
  - Chat history stays strictly on your Mac (`~/Library/Application Support/TIMPPrivateChat/chat_history.json`) with a one-click **Clear** button.
  - Per-turn token count, micro-USDC cost, latency, E2EE lock badge, and collapsible model reasoning block.

## Build & Install

```bash
cd macos
./build-app.sh       # Produces dist/TIMP Private Chat.app
./install.sh         # Installs to /Applications/TIMP Private Chat.app
```

For full wallet signing, channel deposit/withdraw, and local proxy operation, install the TIMP Python runtime (`~/.timp-demo/protocol/.venv`) using `demo/setup.sh` or `cd protocol && uv sync --extra dcap`.
