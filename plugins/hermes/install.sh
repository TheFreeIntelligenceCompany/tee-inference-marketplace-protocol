#!/usr/bin/env bash
# One-line installer for the TIMP Hermes Agent plugins (`timp` + `timp-provider`).
#
#   curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/master/plugins/hermes/install.sh | bash
#
# Installs:
#   ~/.hermes/plugins/timp/           Standalone plugin (tools, /timp command, hermes timp CLI, skill)
#   ~/.hermes/plugins/timp-provider/  Model provider plugin (`--provider timp`, Base mainnet default)
#   ~/.timp-demo/protocol/.venv/      Local verifying proxy (`timp`) + SHA-256-verified NVIDIA `nvattest`
#
# Safe to re-run; never creates or modifies any wallet files.
set -euo pipefail

REPO_URL="${TIMP_REPO_URL:-https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol.git}"
REPO_REF="${TIMP_REPO_REF:-master}"
HERMES_HOME_DIR="${HERMES_HOME:-$HOME/.hermes}"
PLUGINS_DIR="$HERMES_HOME_DIR/plugins"

step() { printf '\n==> %s\n' "$*"; }
die()  { printf '\nError: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v git  >/dev/null 2>&1 || die "git is required"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

step "Fetching TIMP Hermes plugins ($REPO_REF)"
git clone --depth 1 --branch "$REPO_REF" --filter=blob:none --sparse "$REPO_URL" "$TMP/repo" >/dev/null 2>&1
git -C "$TMP/repo" sparse-checkout set plugins/hermes install.sh >/dev/null 2>&1

step "Installing plugins into $PLUGINS_DIR"
mkdir -p "$PLUGINS_DIR"
rm -rf "$PLUGINS_DIR/timp" "$PLUGINS_DIR/timp-provider"
cp -R "$TMP/repo/plugins/hermes/timp" "$PLUGINS_DIR/timp"
cp -R "$TMP/repo/plugins/hermes/timp-provider" "$PLUGINS_DIR/timp-provider"

if [[ "${TIMP_SKIP_VERIFIER:-0}" != "1" ]]; then
  step "Ensuring local TIMP verifier (`timp` + `nvattest`) is installed"
  bash "$TMP/repo/install.sh"
fi

printf '\nTIMP Hermes plugins installed!\n'
printf '  - %s/timp           (tools, /timp slash command, hermes timp CLI, skill)\n' "$PLUGINS_DIR"
printf '  - %s/timp-provider  (TIMP model provider for Base mainnet)\n' "$PLUGINS_DIR"
printf '\nNext in Hermes Agent:\n'
printf '  1. Enable the plugins:  hermes plugins enable timp && hermes plugins enable timp-provider\n'
printf '  2. Set up your wallet:  /timp setup   (or `hermes timp setup`)\n'
printf '  3. Fund on Base:        $1-$5 USDC + ~$0.05 ETH (gas)\n'
printf '  4. Run private LLM:     hermes --provider timp -m Jaython/Qwen4-35B-A3B-FP8-Uncensored\n'
