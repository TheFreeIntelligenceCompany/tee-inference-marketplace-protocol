#!/usr/bin/env bash
# TIMP Live H200 Demo: one-command setup for Typo + the verifying TIMP proxy.
#
#   curl -fsSL https://thefreeintelligencecompany.github.io/tee-inference-marketplace-protocol/setup.sh | bash
#
# Safe to re-run: it updates what is already installed and never replaces an
# existing wallet. Installs only into your home folder (no sudo):
#   ~/.timp-demo            TIMP protocol + Python environment
#   ~/.local/bin/timp-demo  the launcher you run afterwards
#   ~/.typo/timp/           your testnet wallet (created by Typo, mode 0600)
set -euo pipefail

PROTOCOL_TAR_URL="${TIMP_PROTOCOL_TAR_URL:-https://github.com/TheFreeIntelligenceCompany/nanocode-timp/releases/download/v0.1.0-timp/timp-protocol-v0.1.0.tar.gz}"
INSTALL_DIR="${TIMP_DEMO_DIR:-$HOME/.timp-demo}"
BIN_DIR="$HOME/.local/bin"
LAUNCHER="$BIN_DIR/timp-demo"

if [[ -t 1 ]]; then B=$'\033[1m'; R=$'\033[31m'; G=$'\033[32m'; N=$'\033[0m'; else B=; R=; G=; N=; fi
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$N"; }
die()  { printf '\n%sSetup stopped:%s %s\n\nFix that, then run the same command again. It is safe to re-run.\n' "$R" "$N" "$*" >&2; exit 1; }

# --- 0. Check everything up front, before installing anything --------------
case "$(uname -s)" in
  Darwin|Linux) ;;
  *) die "this installer supports macOS and Linux. On Windows, run it inside WSL (Ubuntu)." ;;
esac

problems=()
git --version   >/dev/null 2>&1 || problems+=("git is missing. macOS: run 'xcode-select --install'. Linux: install git with your package manager.")
command -v curl >/dev/null 2>&1 || problems+=("curl is missing. Install it with your package manager.")
if ! command -v npm >/dev/null 2>&1 || ! command -v node >/dev/null 2>&1; then
  problems+=("Node.js 20 or newer is missing. Install it from https://nodejs.org (it includes npm).")
elif (( $(node -p 'process.versions.node.split(".")[0]') < 20 )); then
  problems+=("Node.js $(node -v) is too old. Install Node.js 20 or newer from https://nodejs.org.")
fi
if ((${#problems[@]})); then
  printf '\n%sBefore setup can run:%s\n' "$R" "$N" >&2
  printf '  - %s\n' "${problems[@]}" >&2
  die "missing prerequisites (listed above)."
fi

# --- 1. Typo ---------------------------------------------------------------
step "1/4 Installing Typo (npm package free-typo-code >= 0.1.18)"
if ! npm install -g --no-fund --no-audit --loglevel=error --allow-scripts=free-typo-code "free-typo-code@>=0.1.18" 2>/dev/null \
  && ! npm install -g --no-fund --no-audit --loglevel=error "free-typo-code@>=0.1.18"; then
  die "npm could not install free-typo-code (>= 0.1.18).
If the error mentions EACCES or 'permission denied', tell npm to install into your home folder:
    npm config set prefix ~/.local"
fi
TYPO_BIN="$(npm prefix -g)/bin/typo"
[[ -x "$TYPO_BIN" ]] || TYPO_BIN="$(command -v typo || true)"
[[ -n "$TYPO_BIN" && -x "$TYPO_BIN" ]] || die "Typo installed, but the 'typo' command could not be found. Check 'npm prefix -g'."

# Guard against stale CDN / older Typo binaries (< 0.1.18) that do not recognize
# 'typo timp setup' and would treat those words as chat prompts.
TYPO_VER="$("$TYPO_BIN" --version 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true)"
if [[ -z "$TYPO_VER" ]] || ! node -e '
  const [a,b,c] = (process.argv[1] || "0.0.0").split(".").map(Number);
  process.exit((a > 0 || b > 1 || (b === 1 && c >= 18)) ? 0 : 1);
' "$TYPO_VER"; then
  die "Found Typo version '${TYPO_VER:-unknown}' at $TYPO_BIN, but >= 0.1.18 is required for TIMP.
Try clearing npm cache and re-running:  npm install -g free-typo-code@latest"
fi
SHADOW_TYPO="$(command -v typo || true)"
if [[ -n "$SHADOW_TYPO" && "$SHADOW_TYPO" != "$TYPO_BIN" ]]; then
  echo "Note: '$SHADOW_TYPO' comes earlier in your PATH than '$TYPO_BIN'." >&2
  echo "      timp-demo always uses '$TYPO_BIN' (v$TYPO_VER), so this demo works fine." >&2
fi

# --- 2. TIMP verifying proxy -----------------------------------------------
step "2/4 Installing the TIMP verifying proxy (with the Intel TDX quote verifier)"
UV_BIN="$(command -v uv || true)"
if [[ -z "$UV_BIN" ]]; then
  echo "Installing uv (Python package manager) into $BIN_DIR ..."
  curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR="$BIN_DIR" UV_NO_MODIFY_PATH=1 sh
  UV_BIN="$BIN_DIR/uv"
fi
[[ -x "$UV_BIN" ]] || die "uv could not be installed. See https://docs.astral.sh/uv/ and re-run."

mkdir -p "$INSTALL_DIR"
tmp_proto="$(mktemp /tmp/timp-protocol.XXXXXX.tar.gz)"
curl -fsSL "$PROTOCOL_TAR_URL" -o "$tmp_proto" \
  || { rm -f "$tmp_proto"; die "could not download TIMP protocol package from $PROTOCOL_TAR_URL. Check your internet connection."; }
tar -xzf "$tmp_proto" -C "$INSTALL_DIR"
rm -f "$tmp_proto"
(cd "$INSTALL_DIR/protocol" && "$UV_BIN" sync --quiet --extra dcap) \
  || die "the Python environment in $INSTALL_DIR/protocol could not be built (see the uv error above)."

# --- 3. Launcher -----------------------------------------------------------
step "3/4 Installing the 'timp-demo' command into $BIN_DIR"
mkdir -p "$BIN_DIR"
{
  echo '#!/usr/bin/env bash'
  echo '# Generated by the TIMP demo setup.sh. Re-run setup to update.'
  printf 'INSTALL_DIR=%q\nTYPO=%q\n' "$INSTALL_DIR" "$TYPO_BIN"
  cat <<'LAUNCHER'
set -euo pipefail

KEY="$HOME/.typo/timp/wallet.key"
PORT="${TIMP_PORT:-8787}"
LOG="$INSTALL_DIR/proxy.log"

# Live H200 enclave on Base Sepolia. The proxy refuses to talk to anything
# whose Intel TDX quote does not match these exact measurements.
export TIMP_RPC_URL="${TIMP_RPC_URL:-https://sepolia.base.org}"
export TIMP_CONTRACT_ADDRESS="${TIMP_CONTRACT_ADDRESS:-0xA54538446Add7a6cCbb62087eA9a433eA712806e}"
export TIMP_PROVIDERS="${TIMP_PROVIDERS:-https://536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network}"
export TIMP_EXPECTED_CHAIN_ID="${TIMP_EXPECTED_CHAIN_ID:-84532}"
export TIMP_CONFIRMATIONS="${TIMP_CONFIRMATIONS:-16}"
export TIMP_PROXY_TOKEN="${TIMP_PROXY_TOKEN:-timp-local}"
PINNED='{"mrtd":["83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97"],"rtmr3":["5d1efa3e2a1d34f2e867c85cb946d20c0b8d7586fa331558274a275e4934970dfe2dc0c2cc5dda3c94ab952aacc46f3b"]}'
export TIMP_EXPECTED_MEASUREMENTS="${TIMP_EXPECTED_MEASUREMENTS:-$PINNED}"
# One Python for everything (has timp, dcap-qvl, eth_account, web3).
# Typo's wallet helpers find it through TIMP_PYTHON.
export TIMP_PYTHON="$INSTALL_DIR/protocol/.venv/bin/python3"
export TIMP_PROXY_URL="http://127.0.0.1:$PORT/v1"
export TIMP_API_KEY="$TIMP_PROXY_TOKEN"

timp() { local cmd="$1"; shift; (cd "$INSTALL_DIR/protocol" && exec "$TIMP_PYTHON" -m timp "$cmd" --private-key-file "$KEY" "$@"); }
proxy_up() { curl --noproxy '*' -fsS -m 2 "http://127.0.0.1:$PORT/healthz" 2>/dev/null | grep -q timp-autopilot-proxy; }
port_busy() { curl --noproxy '*' -s -m 2 -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null; }
ensure_wallet() { [[ -f "$KEY" ]] || "$TYPO" timp setup; }

check_funds() {
  local json verdict
  if ! json="$(timp status --json 2>&1)"; then
    echo "Note: could not read your balances right now; continuing anyway." >&2
    return 0
  fi
  verdict="$(printf '%s' "$json" | "$TIMP_PYTHON" -c '
import json, sys
raw = sys.stdin.read(); s = json.loads(raw[raw.find("{"):])
need = [n for n, v in (("ETH", s["eth_balance_wei"]), ("USDC", s["usdc_balance_micro"])) if v == 0]
print(" ".join(need) + " " + s["buyer_address"] if need and s["total_remaining_micro_usdc"] == 0 else "ok")
' 2>/dev/null || echo ok)"
  [[ "$verdict" == ok ]] && return 0
  local addr="${verdict##* }" need="${verdict% *}"
  cat >&2 <<EOF

Your testnet wallet still needs: ${need// / and }
  Address: $addr

  Free testnet USDC (choose "Base Sepolia"): https://faucet.circle.com/
  Free testnet ETH:                          https://portal.cdp.coinbase.com/products/faucet
                                   or        https://www.alchemy.com/faucets/base-sepolia

These are practice tokens with no real value. Faucets usually arrive in under a minute.
Check with:  ~/.local/bin/timp-demo status    then run ~/.local/bin/timp-demo again.
EOF
  exit 1
}

start_proxy() {
  if proxy_up; then return 1; fi   # already running (e.g. 'timp-demo up' in another terminal)
  if port_busy; then
    echo "Port $PORT is used by another program. Free it, or pick another port: TIMP_PORT=8790 ~/.local/bin/timp-demo" >&2
    exit 1
  fi
  echo "Starting the verifying proxy in the background (log: $LOG) ..."
  (cd "$INSTALL_DIR/protocol" && exec nohup "$TIMP_PYTHON" -m timp up \
      --private-key-file "$KEY" --port "$PORT" >"$LOG" 2>&1) &
  PROXY_PID=$!
  trap 'kill "$PROXY_PID" 2>/dev/null || true' EXIT
  for _ in $(seq 1 90); do
    proxy_up && return 0
    if ! kill -0 "$PROXY_PID" 2>/dev/null; then
      echo "The proxy stopped while starting. Last lines of $LOG:" >&2
      tail -n 20 "$LOG" >&2
      exit 1
    fi
    sleep 1
  done
  echo "The proxy did not answer within 90 seconds. See $LOG" >&2
  kill "$PROXY_PID" 2>/dev/null || true
  exit 1
}

run_typo() {
  ensure_wallet
  check_funds
  if verify_out="$(verify_enclave --short 2>&1)"; then
    printf '\033[32m✓ %s\033[0m\n' "$verify_out" >&2
  else
    printf '\033[31mHardware attestation check failed:\033[0m %s\n' "$verify_out" >&2
    exit 1
  fi
  start_proxy || true   # returns 1 when a proxy is already running; reuse it
  echo "Proxy ready (127.0.0.1:$PORT). First message opens a 1h Base Sepolia channel (~10–30s); later turns are ~2–3s." >&2
  "$TYPO" --provider timp "$@"
}

verify_enclave() {
  local short="${1:-}"
  (cd "$INSTALL_DIR/protocol" && "$TIMP_PYTHON" - "$short" <<'PY'
import json, os, sys
from timp.buyer import verify_dcap_tdx_attestation, verify_provider_tls_attestation

short = len(sys.argv) > 1 and sys.argv[1] == "--short"
url = os.environ["TIMP_PROVIDERS"].split(",")[0].strip()
expected = json.loads(os.environ["TIMP_EXPECTED_MEASUREMENTS"])
pin, report = verify_provider_tls_attestation(
    url,
    attestation_verifier=lambda r, nonce, meter, spki: verify_dcap_tdx_attestation(
        r, nonce, meter, spki, expected_measurements=expected
    ),
    allow_unverified_dev_attestation=False,
)
spki = "0x" + pin.hex()
if short:
    print(f"Intel TDX + H200 CC quote & TLS SPKI verified ({spki[:10]}...{spki[-6:]})")
    raise SystemExit(0)
print("VERIFIED: Intel TDX DCAP quote + pinned MRTD/RTMR3 + live TLS SPKI match (0 tokens spent)")
print(json.dumps({
    "provider_url": url,
    "meter_address": report.get("meter_address"),
    "tls_spki_sha256": spki,
    "tdx_quote_collected": report.get("tdx_quote_collected"),
    "gpu_collected": (report.get("gpu_evidence") or {}).get("collected"),
    "tdx_gpu_report_data_match": report.get("report_data") == (report.get("gpu_evidence") or {}).get("nonce"),
}, indent=2))
PY
  )
}

usage() {
  cat <<'EOF'
timp-demo: Typo + live confidential H200 (Qwen/Qwen4-35B-A3B-FP8) on Base Sepolia testnet

  timp-demo verify             Cryptographically verify H200 TDX quote & TLS pin (0 tokens needed!)
  timp-demo                    Chat in Typo (starts and stops the verifying proxy for you)
  timp-demo -p "question"      One-shot answer, then exit (any Typo flags work)
  timp-demo wallet             Show your wallet address, QR code and balances
  timp-demo drip               Request free Base Sepolia ETH + USDC from the TIMP demo faucet
  timp-demo status             Show balances and whether the proxy is running
  timp-demo up                 Run only the proxy at http://127.0.0.1:8787/v1 (for curl / SDKs)
  timp-demo withdraw 0xADDR [--dry-run]   Send leftover testnet USDC to 0xADDR
  timp-demo models | reclaim   Advanced proxy commands
EOF
}

case "${1:-}" in
  help|-h|--help)     usage ;;
  verify)             verify_enclave ;;
  ""|-*)              run_typo "$@" ;;
  chat)               shift; run_typo "$@" ;;
  wallet|fund|setup)  "$TYPO" timp setup | sed 's/TIMP_PROXY_TOKEN=timp-local timp up.*/timp-demo up/g; s/`timp up`/~\/.local\/bin\/timp-demo up/g; s/typo --provider timp/~\/.local\/bin\/timp-demo/g' ;;
  drip)
    ensure_wallet
    addr="$(awk '{print $1}' "$HOME/.typo/timp/wallet.addr" 2>/dev/null || true)"
    [[ -n "$addr" ]] || { echo "Wallet address not found; run ~/.local/bin/timp-demo wallet" >&2; exit 1; }
    curl -sS -X POST "https://timp-sepolia-faucet.vercel.app/drip" \
      -H "Content-Type: application/json" \
      -d "{\"address\":\"$addr\"}"
    echo ""
    ;;
  status)             "$TYPO" timp status | sed 's/TIMP_PROXY_TOKEN=timp-local timp up.*/timp-demo up/g; s/`timp up`/~\/.local\/bin\/timp-demo up/g' ;;
  withdraw)           shift; "$TYPO" timp withdraw "$@" ;;
  up)                 shift; ensure_wallet; timp up --port "$PORT" "$@" ;;
  *)                  cmd="$1"; shift; timp "$cmd" "$@" ;;
esac
LAUNCHER
} >"$LAUNCHER"
chmod +x "$LAUNCHER"

# Make plain 'timp-demo' work in new terminals.
path_note=""
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    sh_name="${SHELL:-}"
    case "${sh_name##*/}" in
      zsh)  rc="$HOME/.zshrc" ;;
      bash) [[ "$(uname -s)" == Darwin ]] && rc="$HOME/.bash_profile" || rc="$HOME/.bashrc" ;;
      fish) rc="" ;;
      *)    rc="$HOME/.profile" ;;
    esac
    if [[ -n "$rc" ]]; then
      line='export PATH="$HOME/.local/bin:$PATH"'
      grep -qsF "$line" "$rc" || printf '\n# Added by the TIMP demo installer\n%s\n' "$line" >>"$rc"
      path_note="(Added ~/.local/bin to your PATH in $rc, so new terminals can type just 'timp-demo'.)"
    else
      path_note="(fish users: run 'fish_add_path ~/.local/bin' to type just 'timp-demo'.)"
    fi
    ;;
esac

# Also symlink into /usr/local/bin if writable so plain 'timp-demo' works immediately.
if [[ -d /usr/local/bin && -w /usr/local/bin && ! -e /usr/local/bin/timp-demo ]]; then
  ln -sf "$LAUNCHER" /usr/local/bin/timp-demo 2>/dev/null || true
fi

# --- 4. Wallet + auto-drip -------------------------------------------------
step "4/4 Creating & funding your Base Sepolia testnet wallet"
TIMP_PYTHON="$INSTALL_DIR/protocol/.venv/bin/python3" "$TYPO_BIN" timp setup \
  | sed '/^Next steps:/,$d' \
  || die "Typo could not create your wallet (see the error above)."

FAUCET_URL="${TIMP_FAUCET_URL:-https://timp-sepolia-faucet.vercel.app/drip}"
WALLET_ADDR="$(awk '{print $1}' "$HOME/.typo/timp/wallet.addr" 2>/dev/null || true)"
DRIP_OK=0
if [[ -n "$WALLET_ADDR" ]]; then
  echo ""
  echo "Requesting starter Base Sepolia testnet tokens (0.0005 ETH + 0.50 USDC) for $WALLET_ADDR ..."
  DRIP_RESP="$(curl -sS -m 45 -X POST "$FAUCET_URL" \
    -H "Content-Type: application/json" \
    -d "{\"address\":\"$WALLET_ADDR\"}" 2>/dev/null || true)"
  if echo "$DRIP_RESP" | grep -qE '"status":"(funded|already_funded)"'; then
    DRIP_OK=1
    printf '%s✓ Testnet wallet funded automatically!%s (%s)\n' "$G$B" "$N" "$DRIP_RESP"
  else
    echo "Auto-drip unavailable (${DRIP_RESP:-network error}); you can use the free Circle & Coinbase faucets below." >&2
  fi
fi

if [[ "$DRIP_OK" == "1" ]]; then
cat <<DONE

${G}${B}Setup complete — ready to chat right now!${N}

  1. Verify the live H200 hardware attestation (optional, 0 tokens):
       ~/.local/bin/timp-demo verify

  2. Start chatting with the live confidential H200:
       ~/.local/bin/timp-demo

  Inside Typo, try /proof and /wallet.
  All commands: ~/.local/bin/timp-demo help
  ${path_note}
DONE
else
cat <<DONE

${G}${B}Setup complete.${N} Two steps left:

  1. Fund the wallet address printed above with free testnet tokens
     (practice money, no real value):
       USDC (choose "Base Sepolia"):  https://faucet.circle.com/
       ETH  (one-time network fee):   https://portal.cdp.coinbase.com/products/faucet

  2. Start chatting with the live confidential H200:
       ~/.local/bin/timp-demo

  Forgot the address?  ~/.local/bin/timp-demo wallet
  All commands:        ~/.local/bin/timp-demo help
  ${path_note}
DONE
fi
