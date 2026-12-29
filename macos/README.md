# TIMP Private Chat (macOS)

Native SwiftUI macOS 14+ app for end-to-end encrypted, hardware-attested private chat with the **Phala Intel TDX + NVIDIA H200** TIMP enclave (`Jaython/Qwen4-35B-A3B-FP8-Uncensored`) on **Base Mainnet**, paid with real USDC.

## Features

- **Verification by the app's own local proxy**:
  - The app starts the TIMP verifying proxy, which checks the Intel TDX quote, all five pinned measurements and the TLS key the quote binds. The app says "verified" only when that proxy reports a current check.
  - It talks only to the proxy it started, with an API key that is new at every launch, and stops it on quit.
  - The GPU is checked at boot by the measured dstack image.
- **Base Wallet & Channel Management**:
  - Live native JSON-RPC reads for Wallet ETH, USDC (`balanceOf`), and `DeliveryChannel` withdrawable credit (`credit`).
  - **Deposit** (fund a `DeliveryChannel`) and **Withdraw** (close expired channels & reclaim unused USDC).
- **Local Verifying OpenAI Proxy (`127.0.0.1:8787`)**:
  - Toggle to start/stop it, with one-click copy of the URL and of a `curl` request that includes this launch's API key.
- **Private Local-Only Chat**:
  - Chat history stays strictly on your Mac (`~/Library/Application Support/TIMPPrivateChat/chat_history.json`) with a one-click **Clear** button.
  - Per-turn token count, the charge the proxy reports, latency, E2EE lock badge, and collapsible model reasoning block.

## Build & Install

```bash
cd macos
./build-app.sh       # Produces dist/TIMP Private Chat.app
./install.sh         # Installs to /Applications/TIMP Private Chat.app
```

For full wallet signing, channel deposit/withdraw, and local proxy operation, install the TIMP Python runtime (`~/.timp-demo/protocol/.venv`) using `demo/setup.sh` or `cd protocol && uv sync --extra dcap`.
