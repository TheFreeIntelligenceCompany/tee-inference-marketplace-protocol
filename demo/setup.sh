#!/usr/bin/env bash
# TIMP Live H200 Demo: one-command setup for Typo + the verifying TIMP proxy.
#
#   curl -fsSL https://thefreeintelligencecompany.github.io/tee-inference-marketplace-protocol/setup.sh | bash
#
# Safe to re-run: it updates what is already installed and never replaces an
# existing wallet. Installs only into your home folder (no sudo):
#   ~/.timp-demo            TIMP protocol + Python environment
#   ~/.local/bin/timp-demo  the launcher you run afterwards
#   ~/.typo/timp/           your wallet (mode 0600) and the proxy token
set -euo pipefail

PROTOCOL_TAR_URL="${TIMP_PROTOCOL_TAR_URL:-https://github.com/TheFreeIntelligenceCompany/nanocode-timp/releases/download/v0.2.0-timp/timp-protocol-v0.2.0.tar.gz}"
# The release step fills this with the SHA-256 of timp-protocol-v0.2.0.tar.gz
# (protocol/enclave/MAINNET_RELEASE.md). Setup installs nothing while it is empty.
PROTOCOL_SHA256=""
PROTOCOL_SHA256="${TIMP_PROTOCOL_SHA256:-$PROTOCOL_SHA256}"
TYPO_VERSION=0.1.30
UV_VERSION=0.14.0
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
[[ -n "$PROTOCOL_SHA256" ]] || die "TIMP runtime v0.2.0 is not released yet: this script has no checksum for it. Nothing was installed."

problems=()
git --version   >/dev/null 2>&1 || problems+=("git is missing. macOS: run 'xcode-select --install'. Linux: install git with your package manager.")
command -v curl >/dev/null 2>&1 || problems+=("curl is missing. Install it with your package manager.")
command -v lsof >/dev/null 2>&1 || problems+=("lsof is missing. Install it with your package manager.")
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

# --- 1. Typo ---------------------------------------------------------------
step "1/4 Installing Typo (npm package free-typo-code $TYPO_VERSION)"
if ! npm install -g --no-fund --no-audit --loglevel=error --allow-scripts=free-typo-code "free-typo-code@$TYPO_VERSION" 2>/dev/null \
  && ! npm install -g --no-fund --no-audit --loglevel=error "free-typo-code@$TYPO_VERSION"; then
  die "npm could not install free-typo-code $TYPO_VERSION.
If the error mentions EACCES or 'permission denied', tell npm to install into your home folder:
    npm config set prefix ~/.local"
fi
TYPO_BIN="$(npm prefix -g)/bin/typo"
[[ -x "$TYPO_BIN" ]] || TYPO_BIN="$(command -v typo || true)"
[[ -n "$TYPO_BIN" && -x "$TYPO_BIN" ]] || die "Typo installed, but the 'typo' command could not be found. Check 'npm prefix -g'."

TYPO_VER="$("$TYPO_BIN" --version 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true)"
[[ "$TYPO_VER" == "$TYPO_VERSION" ]] || die "Found Typo version '${TYPO_VER:-unknown}' at $TYPO_BIN, but this setup installs $TYPO_VERSION."
SHADOW_TYPO="$(command -v typo || true)"
if [[ -n "$SHADOW_TYPO" && "$SHADOW_TYPO" != "$TYPO_BIN" ]]; then
  echo "Note: '$SHADOW_TYPO' comes earlier in your PATH than '$TYPO_BIN'." >&2
  echo "      timp-demo always uses '$TYPO_BIN' (v$TYPO_VER), so this demo works fine." >&2
fi

# --- 2. TIMP verifying proxy -----------------------------------------------
step "2/4 Installing the TIMP verifying proxy (with the Intel TDX quote verifier)"
fetch_checked "$PROTOCOL_TAR_URL" "$PROTOCOL_SHA256" "$TMP_DIR/timp-protocol.tar.gz"
mkdir -p "$INSTALL_DIR"
install_uv
tar -xzf "$TMP_DIR/timp-protocol.tar.gz" -C "$INSTALL_DIR"
(cd "$INSTALL_DIR/protocol" && "$UV_BIN" sync --quiet --locked --extra dcap) \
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

# Live H200 enclave on Base Mainnet. The proxy refuses to talk to anything
# whose Intel TDX quote does not match these exact measurements.
export TIMP_RPC_URL="${TIMP_RPC_URL:-https://mainnet.base.org}"
export TIMP_CONTRACT_ADDRESS="${TIMP_CONTRACT_ADDRESS:-0x6da15Ff27118f7504641DaB20c2100C32E529963}"
export TIMP_PROVIDERS="${TIMP_PROVIDERS:-https://536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network}"
MODEL="${TIMP_MODEL:-Jaython/Qwen4-35B-A3B-FP8-Uncensored}"
export TIMP_EXPECTED_CHAIN_ID="${TIMP_EXPECTED_CHAIN_ID:-8453}"
export TIMP_CONFIRMATIONS="${TIMP_CONFIRMATIONS:-16}"
# A random token of this install. Only this user can read the file.
TOKEN_FILE="$HOME/.typo/timp/proxy.token"
if [[ ! -s "$TOKEN_FILE" ]]; then
  (umask 077; mkdir -p "$HOME/.typo/timp"; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$TOKEN_FILE")
fi
chmod 600 "$TOKEN_FILE"
export TIMP_PROXY_TOKEN="$(cat "$TOKEN_FILE")"
PIDFILE="$INSTALL_DIR/proxy-$PORT.pid"
# The only web page that may use the proxy: the browser chat on the demo site.
export TIMP_PROXY_ALLOW_ORIGIN="${TIMP_PROXY_ALLOW_ORIGIN-https://thefreeintelligencecompany.github.io}"
PINNED='{"mrtd":["83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97"],"rtmr0":[""],"rtmr1":[""],"rtmr2":[""],"rtmr3":[""]}'
export TIMP_EXPECTED_MEASUREMENTS="${TIMP_EXPECTED_MEASUREMENTS:-$PINNED}"
# One Python for everything (has timp, dcap-qvl, eth_account, web3).
# Typo finds it through TIMP_PYTHON.
export TIMP_PYTHON="$INSTALL_DIR/protocol/.venv/bin/python3"

timp() { local cmd="$1"; shift; (cd "$INSTALL_DIR/protocol" && exec "$TIMP_PYTHON" -m timp "$cmd" --private-key-file "$KEY" "$@"); }
# Only a proxy that this launcher started is used: another listener must never get the token.
our_proxy() { local pid; pid="$(cat "$PIDFILE" 2>/dev/null)" && lsof -nP -a -p "$pid" -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; }
proxy_up() { our_proxy && curl --noproxy '*' -fsS -m 2 "http://127.0.0.1:$PORT/healthz" 2>/dev/null | grep -q timp-autopilot-proxy; }
port_busy() { curl --noproxy '*' -s -m 2 -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null; }
# Creates the wallet once and never replaces it.
ensure_wallet() {
  "$TIMP_PYTHON" - "$KEY" <<'PY' >/dev/null
import os, pathlib, sys
from eth_account import Account

key_path = pathlib.Path(sys.argv[1])
key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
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
    Account.from_key(raw)
else:
    acct = Account.create()
    with os.fdopen(os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write("0x" + bytes(acct.key).hex() + "\n")
    if Account.from_key(key_path.read_text().strip()).address != acct.address:
        raise SystemExit("the wallet key could not be read back from " + str(key_path))
PY
}
wallet_address() {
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

Your Base Mainnet wallet still needs: ${need// / and }
  Address: $addr

  Network: Base Mainnet (chain ID 8453)
  USDC:    0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 (Circle native USDC on Base)
  ETH:     ~0.001 ETH on Base for one-time channel open gas

Check with:  ~/.local/bin/timp-demo status    then run ~/.local/bin/timp-demo again.
EOF
  exit 1
}

start_proxy() {
  if proxy_up; then return 1; fi   # already running (e.g. 'timp-demo up' in another terminal)
  if port_busy; then
    echo "Port $PORT is used by a program that timp-demo did not start. Free it, or pick another port: TIMP_PORT=8790 ~/.local/bin/timp-demo" >&2
    exit 1
  fi
  echo "Starting the verifying proxy in the background (log: $LOG) ..."
  (cd "$INSTALL_DIR/protocol" && exec nohup "$TIMP_PYTHON" -m timp up \
      --private-key-file "$KEY" --port "$PORT" >"$LOG" 2>&1) &
  PROXY_PID=$!
  echo "$PROXY_PID" >"$PIDFILE"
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
  start_proxy || true   # returns 1 when our proxy is already running; reuse it
  export TIMP_PROXY_URL="http://127.0.0.1:$PORT/v1" TIMP_API_KEY="$TIMP_PROXY_TOKEN"
  echo "Proxy ready (127.0.0.1:$PORT). First message opens a 1h Base Mainnet channel (~10–30s); later turns are ~2–3s." >&2
  # Typo's own default is another model. A --model among the user's flags comes later and wins.
  "$TYPO" --provider timp --model "$MODEL" "$@"
}

verify_enclave() {
  local short="${1:-}"
  (cd "$INSTALL_DIR/protocol" && "$TIMP_PYTHON" - "$short" <<'PY'
import json, os, sys
from timp.buyer import verify_dcap_tdx_attestation, verify_provider_tls_attestation

short = len(sys.argv) > 1 and sys.argv[1] == "--short"
url = os.environ["TIMP_PROVIDERS"].split(",")[0].strip()
expected = json.loads(os.environ["TIMP_EXPECTED_MEASUREMENTS"])
missing = [r for r in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3") if not any(expected.get(r) or [])]
if missing:
    raise SystemExit("not all five measurements are pinned (missing: " + ", ".join(missing) + ")")
pin, report = verify_provider_tls_attestation(
    url,
    attestation_verifier=lambda r, nonce, meter, spki: verify_dcap_tdx_attestation(
        r, nonce, meter, spki, expected_measurements=expected
    ),
    allow_unverified_dev_attestation=False,
)
spki = "0x" + pin.hex()
if short:
    print(f"Intel TDX quote & TLS key verified ({spki[:10]}...{spki[-6:]})")
    raise SystemExit(0)
print("VERIFIED: Intel TDX DCAP quote + all five pinned measurements + live TLS key match (0 tokens spent)")
print(json.dumps({
    "provider_url": url,
    "meter_address": report.get("meter_address"),
    "tls_spki_sha256": spki,
}, indent=2))
PY
  )
}

usage() {
  cat <<'EOF'
timp-demo: Typo + live confidential H200 (Jaython/Qwen4-35B-A3B-FP8-Uncensored) on Base Mainnet

  timp-demo verify             Cryptographically verify the TDX quote & TLS key (0 tokens needed!)
  timp-demo                    Chat in Typo (starts and stops the verifying proxy for you)
  timp-demo -p "question"      One-shot answer, then exit (any Typo flags work)
  timp-demo wallet             Show your wallet address, network and balances
  timp-demo status             Show balances and whether the proxy is running
  timp-demo token              Print the API key of the local proxy
  timp-demo up                 Run only the proxy at http://127.0.0.1:8787/v1 (for curl / SDKs)
  timp-demo withdraw 0xADDR [--amount USDC] [--dry-run]   Send your wallet USDC to 0xADDR
  timp-demo models | reclaim   Advanced proxy commands

  TIMP_BUDGET_USD=5 timp-demo  Raise the total spending cap (default: $1 across all sessions)
EOF
}

case "${1:-}" in
  help|-h|--help)     usage ;;
  verify)             verify_enclave ;;
  ""|-*)              run_typo "$@" ;;
  chat)               shift; run_typo "$@" ;;
  wallet|fund|setup)  ensure_wallet; timp status
                      echo "Fund it: send USDC and about 0.001 ETH for gas, both on Base Mainnet, to the Buyer address above." ;;
  status)             ensure_wallet; timp status
                      if proxy_up; then echo "Proxy:            running on 127.0.0.1:$PORT"; else echo "Proxy:            not running"; fi ;;
  wallet-address)     ensure_wallet; wallet_address ;;
  token)              echo "$TIMP_PROXY_TOKEN" ;;
  up)
    shift; ensure_wallet
    if port_busy; then echo "Port $PORT is already in use." >&2; exit 1; fi
    cd "$INSTALL_DIR/protocol"
    echo $$ >"$PIDFILE"   # exec keeps this process ID
    exec "$TIMP_PYTHON" -m timp up --private-key-file "$KEY" --port "$PORT" "$@" ;;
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

# --- 4. Wallet -------------------------------------------------------------
step "4/4 Creating your Base Mainnet wallet"
WALLET_ADDR="$("$LAUNCHER" wallet-address)" || die "could not create your wallet (see the error above)."
echo "Wallet address: $WALLET_ADDR"

cat <<DONE

${G}${B}Setup complete.${N} Two steps left:

  1. Fund ${WALLET_ADDR} on Base Mainnet (chain ID 8453):
       USDC: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 (e.g. 1–5 USDC)
       ETH:  ~0.001 ETH on Base (one-time channel open gas)

  2. Verify the live hardware attestation (optional, 0 tokens):
       ~/.local/bin/timp-demo verify

  3. Start chatting with the live confidential H200:
       ~/.local/bin/timp-demo

  Forgot the address?  ~/.local/bin/timp-demo wallet
  All commands:        ~/.local/bin/timp-demo help
  ${path_note}
DONE
