#!/usr/bin/env bash
# TIMP Confidential H200 Demo — zero-FreePi standalone installer
#   1. TIMP verifying proxy + CLI (Intel TDX DCAP + TLS SPKI pin + OpenAI API)
#   2. Optional nc-timp (open-source nanocode terminal coding agent, macOS arm64)
#   3. Local Base Sepolia testnet wallet at ~/.timp/wallet.key (mode 0600)
#
# No FreePi, no Node/npm, no git, no sudo. Safe to re-run; never overwrites an
# existing wallet. Installs cleanly into:
#   ~/.timp/                TIMP protocol, venv, and local wallet (wallet.key)
#   ~/.local/bin/timp-open  the launcher you run afterwards
#   ~/.local/bin/nc-timp    open-source nanocode harness (macOS arm64, optional)
set -euo pipefail

PROTOCOL_TAR_URL="${TIMP_PROTOCOL_TAR_URL:-https://github.com/TheFreeIntelligenceCompany/nanocode-timp/releases/download/v0.1.0-timp/timp-protocol-v0.1.0.tar.gz}"
NC_RELEASE_URL="${TIMP_NC_RELEASE_URL:-https://github.com/TheFreeIntelligenceCompany/nanocode-timp/releases/download/v0.1.0-timp/nc-timp-darwin-arm64.tar.gz}"
PROTOCOL_SHA256="${TIMP_PROTOCOL_SHA256:-e42cdce56db78c447bcf7331006ab1adf429d0fac807bc8d0eac96024bbdea4f}"
NC_SHA256="${TIMP_NC_SHA256:-66467dd862239df10411d3be7b0856cd9a93d3c59131de1c6edd1b28e5f5564d}"
UV_VERSION=0.14.0
INSTALL_DIR="${TIMP_OPEN_DIR:-$HOME/.timp}"
BIN_DIR="$HOME/.local/bin"
LAUNCHER="$BIN_DIR/timp-open"
WALLET_DIR="$HOME/.timp"
WALLET_KEY="$WALLET_DIR/wallet.key"

if [[ -t 1 ]]; then B=$'\033[1m'; G=$'\033[32m'; R=$'\033[31m'; N=$'\033[0m'; else B=""; G=""; R=""; N=""; fi
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$N"; }
die()  { printf '\n%sSetup stopped:%s %s\nRe-running this command is safe once fixed.\n' "$R$B" "$N" "$*" >&2; exit 1; }

# --- Preflight -------------------------------------------------------------
OS="$(uname -s)"
ARCH="$(uname -m)"
[[ "$OS" == Darwin || "$OS" == Linux ]] || die "macOS or Linux is required (detected: $OS)."

command -v curl >/dev/null 2>&1 || die "curl is required (install it with your OS package manager)."
command -v lsof >/dev/null 2>&1 || die "lsof is required (install it with your OS package manager)."

sha256_of() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"; else sha256sum "$1"; fi | cut -d' ' -f1; }
# fetch_checked URL SHA256 FILE
fetch_checked() {
  curl -fsSL "$1" -o "$3" || die "could not download $1. Check your internet connection."
  [[ "$(sha256_of "$3")" == "$2" ]] || die "$1 does not match the expected SHA-256. Nothing from it was installed."
}
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Sets UV_BIN to exactly uv $UV_VERSION, kept inside the install folder.
install_uv() {
  local target sum dir="$INSTALL_DIR/uv-$UV_VERSION"
  UV_BIN="$dir/uv"
  [[ -x "$UV_BIN" ]] && return 0
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=aarch64-apple-darwin;      sum=9f29a3f22aff771cb5695eb5e3f77e359177e6d09ea0278b0aa3928ec6b63fb1 ;;
    Darwin-x86_64) target=x86_64-apple-darwin;       sum=07fdb9ee2c47f75a690aa112499a47795d16f4d4c6003e1fb039d129a7f75f45 ;;
    Linux-x86_64)  target=x86_64-unknown-linux-gnu;  sum=5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9 ;;
    Linux-aarch64) target=aarch64-unknown-linux-gnu; sum=8c02faed8eca1fba99194a9ee56c4795ff78d894bb28559cc2898257d7a88fef ;;
    *) die "no uv $UV_VERSION build is pinned for $(uname -s) $(uname -m)." ;;
  esac
  fetch_checked "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$target.tar.gz" "$sum" "$TMP_DIR/uv.tar.gz"
  mkdir -p "$dir"
  tar -xzf "$TMP_DIR/uv.tar.gz" -C "$dir" --strip-components=1
}

mkdir -p "$BIN_DIR" "$WALLET_DIR"

# --- 1. TIMP verifying proxy + CLI -----------------------------------------
step "1/3 Installing open-source TIMP verifying proxy & CLI (with Intel TDX DCAP verifier)"
fetch_checked "$PROTOCOL_TAR_URL" "$PROTOCOL_SHA256" "$TMP_DIR/timp-protocol.tar.gz"
install_uv
tar -xzf "$TMP_DIR/timp-protocol.tar.gz" -C "$INSTALL_DIR"

# This release has no lock file, so take no Python package that is newer than this script.
(cd "$INSTALL_DIR/protocol" && "$UV_BIN" sync --quiet --extra dcap --exclude-newer 2026-12-24) \
  || die "the Python environment in $INSTALL_DIR/protocol could not be built (see the uv error above)."

# --- 2. Optional nanocode terminal harness (nc-timp) -----------------------
step "2/3 Installing nc-timp (open-source nanocode terminal harness, optional)"
NC_BIN=""
if [[ "$OS" == Darwin && "$ARCH" == arm64 ]]; then
  if curl -fsSL "$NC_RELEASE_URL" -o "$TMP_DIR/nc-timp.tar.gz"; then
    [[ "$(sha256_of "$TMP_DIR/nc-timp.tar.gz")" == "$NC_SHA256" ]] || die "$NC_RELEASE_URL does not match the expected SHA-256. Nothing from it was installed."
    tar -xzf "$TMP_DIR/nc-timp.tar.gz" -C "$BIN_DIR" nc-timp
    chmod +x "$BIN_DIR/nc-timp"
    NC_BIN="$BIN_DIR/nc-timp"
    echo "Installed nc-timp -> $NC_BIN"
  else
    echo "Note: could not download prebuilt nc-timp binary; continuing with standalone TIMP CLI + OpenAI proxy." >&2
  fi
else
  echo "Prebuilt nc-timp binary is currently macOS arm64; skipping (standalone TIMP CLI + OpenAI proxy work everywhere)."
fi

# --- 3. Local wallet + timp-open launcher ----------------------------------
step "3/3 Setting up local Base Sepolia wallet & 'timp-open' launcher"
VENV_PY="$INSTALL_DIR/protocol/.venv/bin/python3"

WALLET_ADDR="$("$VENV_PY" - "$WALLET_KEY" <<'PY'
import os, pathlib, sys
from eth_account import Account

key_path = pathlib.Path(sys.argv[1])
key_path.parent.mkdir(parents=True, exist_ok=True)
if key_path.exists():
    raw = key_path.read_text().strip()
    digits = raw[2:] if raw.startswith("0x") else raw
    if 0 < len(digits) < 64:
        # An earlier setup dropped leading zeros. Keep that file and write the full key.
        backup = os.open(str(key_path) + ".orig", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(backup, "w") as f:
            f.write(raw + "\n")
        raw = "0x" + digits.zfill(64)
        tmp = str(key_path) + ".tmp"
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(raw + "\n")
        os.replace(tmp, key_path)
    acct = Account.from_key(raw)
else:
    acct = Account.create()
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("0x" + bytes(acct.key).hex() + "\n")
    if Account.from_key(key_path.read_text().strip()).address != acct.address:
        raise SystemExit("the wallet key could not be read back from " + str(key_path))
print(acct.address)
PY
)" || die "could not create or read local wallet at $WALLET_KEY."

{
  echo '#!/usr/bin/env bash'
  echo '# Generated by the zero-FreePi TIMP setup.sh. Re-run setup to update.'
  printf 'INSTALL_DIR=%q\nNC_BIN=%q\n' "$INSTALL_DIR" "$NC_BIN"
  cat <<'LAUNCHER'
set -euo pipefail

KEY="${TIMP_KEY_FILE:-$HOME/.timp/wallet.key}"
PORT="${TIMP_PORT:-8787}"
LOG="$INSTALL_DIR/proxy.log"

# Live H200 enclave on Base Sepolia. The proxy refuses to talk to anything
# whose Intel TDX quote does not match these exact measurements.
export TIMP_RPC_URL="${TIMP_RPC_URL:-https://sepolia.base.org}"
export TIMP_CONTRACT_ADDRESS="${TIMP_CONTRACT_ADDRESS:-0xA54538446Add7a6cCbb62087eA9a433eA712806e}"
export TIMP_PROVIDERS="${TIMP_PROVIDERS:-https://536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network}"
export TIMP_EXPECTED_CHAIN_ID="${TIMP_EXPECTED_CHAIN_ID:-84532}"
export TIMP_CONFIRMATIONS="${TIMP_CONFIRMATIONS:-16}"
# A random token of this install. Only this user can read the file.
TOKEN_FILE="$HOME/.timp/proxy.token"
if [[ ! -s "$TOKEN_FILE" ]]; then
  (umask 077; mkdir -p "$HOME/.timp"; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$TOKEN_FILE")
fi
chmod 600 "$TOKEN_FILE"
export TIMP_PROXY_TOKEN="$(cat "$TOKEN_FILE")"
PIDFILE="$INSTALL_DIR/proxy-$PORT.pid"
PINNED='{"mrtd":["83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97"],"rtmr3":["5d1efa3e2a1d34f2e867c85cb946d20c0b8d7586fa331558274a275e4934970dfe2dc0c2cc5dda3c94ab952aacc46f3b"]}'
export TIMP_EXPECTED_MEASUREMENTS="${TIMP_EXPECTED_MEASUREMENTS:-$PINNED}"
export TIMP_PYTHON="$INSTALL_DIR/protocol/.venv/bin/python3"

timp() { local cmd="$1"; shift; (cd "$INSTALL_DIR/protocol" && exec "$TIMP_PYTHON" -m timp "$cmd" --private-key-file "$KEY" "$@"); }
# Only a proxy that this launcher started is used: another listener must never get the token.
our_proxy() { local pid; pid="$(cat "$PIDFILE" 2>/dev/null)" && lsof -nP -a -p "$pid" -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; }
proxy_up() { our_proxy && curl --noproxy '*' -fsS -m 2 "http://127.0.0.1:$PORT/healthz" 2>/dev/null | grep -q timp-autopilot-proxy; }
port_busy() { curl --noproxy '*' -s -m 2 -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null; }

wallet_addr() {
  "$TIMP_PYTHON" -c 'import pathlib,sys; from eth_account import Account; print(Account.from_key(pathlib.Path(sys.argv[1]).read_text().strip()).address)' "$KEY"
}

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

Your Base Sepolia testnet wallet still needs: ${need// / and }

  Wallet address:  $addr

Get free practice tokens (no real money):
  USDC (pick "Base Sepolia"):  https://faucet.circle.com/
  ETH  (one-time network fee): https://portal.cdp.coinbase.com/products/faucet

Check with:  ~/.local/bin/timp-open status
EOF
  exit 1
}

PROXY_PID=""
cleanup() { [[ -n "$PROXY_PID" ]] && kill "$PROXY_PID" 2>/dev/null || true; }

start_proxy() {
  if proxy_up; then return 0; fi
  if port_busy; then
    echo "Port $PORT is used by a program that timp-open did not start. Pick another port: TIMP_PORT=8790 ~/.local/bin/timp-open" >&2
    exit 1
  fi
  echo "Starting verifying proxy on 127.0.0.1:$PORT (pinning H200 TDX measurements)..." >&2
  (cd "$INSTALL_DIR/protocol" && exec "$TIMP_PYTHON" -m timp up --private-key-file "$KEY" --port "$PORT") >"$LOG" 2>&1 &
  PROXY_PID=$!
  echo "$PROXY_PID" >"$PIDFILE"
  for _ in $(seq 1 60); do
    proxy_up && return 0
    if ! kill -0 "$PROXY_PID" 2>/dev/null; then
      echo "The TIMP proxy stopped before it was ready. Last lines of $LOG:" >&2
      tail -n 20 "$LOG" >&2; exit 1
    fi
    sleep 0.5
  done
  echo "The TIMP proxy did not respond in 30 seconds. Check $LOG." >&2; exit 1
}

run_chat() {
  local prompt="$*"
  check_funds
  timp chat --model "Qwen/Qwen4-35B-A3B-FP8" --prompt "$prompt"
}

run_nc() {
  if [[ -z "$NC_BIN" || ! -x "$NC_BIN" ]]; then
    echo "nc-timp binary is not installed on this platform ($OSTYPE). Use 'timp-open \"your prompt\"' or 'timp-open up' with any OpenAI client." >&2
    exit 1
  fi
  check_funds
  trap cleanup EXIT INT TERM
  start_proxy
  export TIMP_PROXY_URL="http://127.0.0.1:$PORT/v1" TIMP_API_KEY="$TIMP_PROXY_TOKEN"
  OPENAI_BASE_URL="http://127.0.0.1:$PORT/v1" OPENAI_API_KEY="$TIMP_PROXY_TOKEN" \
    "$NC_BIN" "$@"
}

usage() {
  cat <<'EOF'
timp-open: Zero-FreePi open-source TIMP + live confidential H200 (Qwen/Qwen4-35B-A3B-FP8)

  timp-open verify             Cryptographically verify H200 TDX quote & TLS pin (no tokens needed!)
  timp-open "your question"    Send one verified prompt directly to the H200
  timp-open nc                 Open the nanocode (nc-timp) terminal coding agent
  timp-open token              Print the API key of the local proxy
  timp-open up                 Run OpenAI-compatible proxy at http://127.0.0.1:8787/v1
  timp-open wallet             Show your Base Sepolia wallet address & faucet links
  timp-open status             Show ETH/USDC balances, active channels, and proxy status
  timp-open proof              Show pinned TLS SPKI, enclave quote & latest signed receipt
  timp-open reclaim            Close expired channels and reclaim unused testnet USDC
  timp-open models             List verified models & micro-USDC pricing
EOF
}

verify_enclave() {
  (cd "$INSTALL_DIR/protocol" && "$TIMP_PYTHON" - <<'PY'
import json, os
from timp.buyer import verify_dcap_tdx_attestation, verify_provider_tls_attestation

url = os.environ["TIMP_PROVIDERS"].split(",")[0].strip()
expected = json.loads(os.environ["TIMP_EXPECTED_MEASUREMENTS"])
pin, report = verify_provider_tls_attestation(
    url,
    attestation_verifier=lambda r, nonce, meter, spki: verify_dcap_tdx_attestation(
        r, nonce, meter, spki, expected_measurements=expected
    ),
    allow_unverified_dev_attestation=False,
)
print("VERIFIED: Intel TDX DCAP quote + pinned MRTD/RTMR3 + live TLS SPKI match (0 tokens spent)")
print(json.dumps({
    "provider_url": url,
    "meter_address": report.get("meter_address"),
    "tls_spki_sha256": "0x" + pin.hex(),
}, indent=2))
PY
  )
}

case "${1:-}" in
  ""|help|-h|--help)  usage ;;
  verify)             verify_enclave ;;
  nc|nanocode)        shift; run_nc "$@" ;;
  token)              echo "$TIMP_PROXY_TOKEN" ;;
  up)
    shift
    if port_busy; then echo "Port $PORT is already in use." >&2; exit 1; fi
    cd "$INSTALL_DIR/protocol"
    echo $$ >"$PIDFILE"   # exec keeps this process ID
    exec "$TIMP_PYTHON" -m timp up --private-key-file "$KEY" --port "$PORT" "$@" ;;
  wallet|fund)
    addr="$(wallet_addr)"
    echo "Wallet address: $addr"
    echo "Key file:       $KEY (mode 0600, stays local)"
    echo "USDC faucet:    https://faucet.circle.com/ (select Base Sepolia)"
    echo "ETH faucet:     https://portal.cdp.coinbase.com/products/faucet"
    echo ""
    timp status || true
    ;;
  status)
    timp status
    if proxy_up; then echo "Local proxy: running on http://127.0.0.1:$PORT/v1"; else echo "Local proxy: stopped (start with ~/.local/bin/timp-open up)"; fi
    ;;
  proof)
    if ! proxy_up; then echo "Start the proxy first: ~/.local/bin/timp-open up" >&2; exit 1; fi
    printf 'Authorization: Bearer %s\n' "$TIMP_PROXY_TOKEN" | curl --noproxy '*' -fsS -H @- "http://127.0.0.1:$PORT/timp/proof"
    echo ""
    ;;
  reclaim|models|mcp) cmd="$1"; shift; timp "$cmd" "$@" ;;
  chat)               shift; run_chat "$@" ;;
  *)                  run_chat "$@" ;;
esac
LAUNCHER
} >"$LAUNCHER"
chmod +x "$LAUNCHER"

# Add ~/.local/bin to PATH for future shells
path_note=""
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    sh_name="${SHELL:-}"
    case "${sh_name##*/}" in
      zsh)  rc="$HOME/.zshrc" ;;
      bash) [[ "$OS" == Darwin ]] && rc="$HOME/.bash_profile" || rc="$HOME/.bashrc" ;;
      fish) rc="" ;;
      *)    rc="$HOME/.profile" ;;
    esac
    if [[ -n "$rc" ]]; then
      line='export PATH="$HOME/.local/bin:$PATH"'
      grep -qsF "$line" "$rc" || printf '\n# Added by the TIMP installer\n%s\n' "$line" >>"$rc"
      path_note="(Added ~/.local/bin to your PATH in $rc, so new terminals can run 'timp-open' directly.)"
    else
      path_note="(fish users: run 'fish_add_path ~/.local/bin' to run 'timp-open' directly.)"
    fi
    ;;
esac

cat <<DONE

${G}${B}Setup complete (zero FreePi, zero Node/npm).${N}

  Your Base Sepolia wallet:  $WALLET_ADDR
  Key file (local only):     $WALLET_KEY

Two steps left:
  1. Fund that address with free Base Sepolia testnet tokens (practice money):
       USDC (select "Base Sepolia"):  https://faucet.circle.com/
       ETH  (one-time network fee):   https://portal.cdp.coinbase.com/products/faucet

  2. Send a verified prompt to the live confidential H200:
       ~/.local/bin/timp-open "Explain in one sentence why hardware attestation matters."

  Or launch the open-source nanocode terminal agent (macOS arm64):
       ~/.local/bin/timp-open nc

  Or start the OpenAI-compatible proxy for curl / Python SDK / any agent:
       ~/.local/bin/timp-open up

  All commands: ~/.local/bin/timp-open help
  ${path_note}
DONE
