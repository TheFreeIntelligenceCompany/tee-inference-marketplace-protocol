#!/usr/bin/env bash
# TIMP Live H200 Demo — One-command setup for Typo + verifying TIMP proxy
set -euo pipefail

REPO_URL="https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol.git"
REPO_BRANCH="feat/phala-h100-verifiable-inference"
INSTALL_DIR="${TIMP_DEMO_DIR:-$HOME/.timp-demo}"
BIN_DIR="$HOME/.local/bin"

echo "==> 1/4 Installing Typo (free-typo-code)..."
if ! command -v npm >/dev/null 2>&1; then
  echo "ERROR: npm is required. Install Node.js 20+ from https://nodejs.org and re-run." >&2
  exit 1
fi
npm install -g free-typo-code

echo "==> 2/4 Installing TIMP verifying proxy (with Intel TDX dcap-qvl)..."
if ! command -v git >/dev/null 2>&1; then
  echo "ERROR: git is required." >&2
  exit 1
fi
if ! command -v uv >/dev/null 2>&1; then
  echo "Installing uv..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
fi

if [[ -d "$INSTALL_DIR/.git" ]]; then
  git -C "$INSTALL_DIR" fetch origin "$REPO_BRANCH" --depth 1
  git -C "$INSTALL_DIR" checkout -f FETCH_HEAD
else
  git clone --depth 1 --branch "$REPO_BRANCH" "$REPO_URL" "$INSTALL_DIR"
fi

(cd "$INSTALL_DIR/protocol" && uv sync --extra dcap)

echo "==> 3/4 Installing 'timp-demo' launcher into $BIN_DIR..."
mkdir -p "$BIN_DIR"
cat <<'LAUNCHER' > "$BIN_DIR/timp-demo"
#!/usr/bin/env bash
set -euo pipefail
INSTALL_DIR="${TIMP_DEMO_DIR:-$HOME/.timp-demo}"

export TIMP_RPC_URL="${TIMP_RPC_URL:-https://sepolia.base.org}"
export TIMP_CONTRACT_ADDRESS="${TIMP_CONTRACT_ADDRESS:-0xA54538446Add7a6cCbb62087eA9a433eA712806e}"
export TIMP_PROVIDERS="${TIMP_PROVIDERS:-https://536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network}"
export TIMP_EXPECTED_CHAIN_ID="${TIMP_EXPECTED_CHAIN_ID:-84532}"
export TIMP_CONFIRMATIONS="${TIMP_CONFIRMATIONS:-16}"
export TIMP_PROXY_TOKEN="${TIMP_PROXY_TOKEN:-timp-local}"
export TIMP_EXPECTED_MEASUREMENTS="${TIMP_EXPECTED_MEASUREMENTS:-{\"mrtd\":[\"83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97\"],\"rtmr3\":[\"5d1efa3e2a1d34f2e867c85cb946d20c0b8d7586fa331558274a275e4934970dfe2dc0c2cc5dda3c94ab952aacc46f3b\"]}}"

CMD="${1:-up}"
shift || true

cd "$INSTALL_DIR/protocol"
exec uv run python -m timp "$CMD" --private-key-file "$HOME/.typo/timp/wallet.key" "$@"
LAUNCHER
chmod +x "$BIN_DIR/timp-demo"

echo "==> 4/4 Creating local Base Sepolia wallet..."
typo timp setup || true

cat <<'DONE'

====================================================================
TIMP Live H200 Demo is installed!
====================================================================

1) Fund your wallet above with FREE Base Sepolia testnet tokens:
   - Testnet USDC (select Base Sepolia): https://faucet.circle.com/
   - Testnet ETH (for channel gas):      https://portal.cdp.coinbase.com/products/faucet

2) Start the local TDX-verifying proxy (Terminal 1):
   ~/.local/bin/timp-demo up

3) Run Typo against live Qwen4-35B-A3B-FP8 on H200 (Terminal 2):
   typo --provider timp

   (Inside Typo, type /timp and /proof to inspect live receipts!)
====================================================================
DONE
