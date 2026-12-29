#!/usr/bin/env bash
# TIMP one-line installer for the local verifying proxy (`timp`) + NVIDIA `nvattest`.
#
#   curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/master/install.sh | bash
#
# Safe to re-run. Installs only inside your home directory (no sudo) and never
# creates or modifies any wallet files:
#   ~/.timp-demo/protocol/.venv   Python 3.12 venv with `timp-protocol[dcap]` and `nvattest`
#   ~/.local/bin/timp             symlink to the `timp` CLI
#   ~/.local/bin/nvattest         SHA-256-verified NVIDIA `nvattest` 2.1.0
set -euo pipefail

REPO_URL="${TIMP_REPO_URL:-https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol.git}"
REPO_REF="${TIMP_REPO_REF:-master}"
INSTALL_DIR="${TIMP_DEMO_DIR:-$HOME/.timp-demo}"
VENV_DIR="$INSTALL_DIR/protocol/.venv"
BIN_DIR="$HOME/.local/bin"

MACOS_NVAT_URL="https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/releases/download/nvattest-macos-v2.1.0/nvattest-macos-arm64-2.1.0.tar.gz"
MACOS_NVAT_SHA256="0cb67843b6ce17a9babc4ab9ed044377cd182f65bf5403ce5e915a74d385eddf"

LINUX_NVAT_URL="https://developer.download.nvidia.com/compute/nvat/redist/libnvat/linux-x86_64/libnvat-linux-x86_64-2.1.0.1795211591-archive.tar.xz"
LINUX_NVAT_SHA256="d0ba170ab0c1df8ca6fb79090a8f0ba4875744d8dbc82bca05ef1b2d52f99030"

step() { printf '\n==> %s\n' "$*"; }
die()  { printf '\nError: %s\n' "$*" >&2; exit 1; }

sha256_check() {
  local expected="$1" file="$2" actual
  if command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  elif command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  else
    die "neither shasum nor sha256sum is installed"
  fi
  [[ "$actual" == "$expected" ]] || die "SHA-256 mismatch for $file (got $actual, expected $expected)"
}

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS/$ARCH" in
  Darwin/arm64|Linux/x86_64) ;;
  *) die "unsupported platform $OS/$ARCH (supported: macOS arm64, Linux x86_64)" ;;
esac

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v git  >/dev/null 2>&1 || die "git is required"

mkdir -p "$INSTALL_DIR/protocol" "$BIN_DIR"

# A Python that TIMP runs on. On a Mac it must be built for Apple Silicon only: an Intel or
# universal Python can load packages of the wrong architecture (ckzg then fails to import).
PY_CHECK='import sys, sysconfig
native = sys.platform != "darwin" or sysconfig.get_platform().endswith("-arm64")
sys.exit(0 if (3, 12) <= sys.version_info[:2] < (3, 14) and native else 1)'
python_ok() { "$1" -c "$PY_CHECK" 2>/dev/null; }
# Older ones cannot fetch a named Python build.
uv_ok() {
  local version
  version="$("$1" --version 2>/dev/null | awk '{print $2}')"
  [[ -n "$version" && "$(printf '0.3.2\n%s\n' "$version" | sort -V | head -n 1)" == 0.3.2 ]]
}

# The old environment comes back if the new one does not work.
TMP="$(mktemp -d)"
OLD_VENV="$VENV_DIR.old.$$"
finish() {
  local status=$?
  if [[ -d "$OLD_VENV" ]]; then
    if [[ $status -eq 0 ]]; then rm -rf "$OLD_VENV"; else rm -rf "$VENV_DIR"; mv "$OLD_VENV" "$VENV_DIR"; fi
  fi
  rm -rf "$TMP"
}
trap finish EXIT
set_old_venv_aside() {
  [[ -e "$VENV_DIR" ]] || return 0
  [[ -f "$VENV_DIR/pyvenv.cfg" ]] || die "$VENV_DIR is not a Python environment. Move it away and run this again."
  mv "$VENV_DIR" "$OLD_VENV"
}
UV_PYTHON_REQUEST="3.12"
if [[ "$OS" == Darwin ]]; then
  UV_PYTHON_REQUEST="cpython-3.12-macos-aarch64-none"
  export UV_PYTHON_PREFERENCE=only-managed
fi

# Find uv, or a compatible Python 3.12/3.13, or bootstrap uv (which fetches Python 3.12 automatically).
UV_BIN=""
for cand in "$(command -v uv 2>/dev/null || true)" "$HOME/.local/bin/uv" "$HOME/.cargo/bin/uv" "$INSTALL_DIR/bin/uv"; do
  if [[ -n "$cand" && -x "$cand" ]] && uv_ok "$cand"; then UV_BIN="$cand"; break; fi
done

PY_BIN=""
if [[ -z "$UV_BIN" ]]; then
  for p in python3.12 python3.13 python3; do
    if command -v "$p" >/dev/null 2>&1; then
      if python_ok "$p"; then
        PY_BIN="$(command -v "$p")"
        break
      fi
    fi
  done
fi

if [[ -z "$UV_BIN" && -z "$PY_BIN" ]]; then
  step "Installing uv (to provide Python 3.12 for TIMP)"
  curl -LsSf https://astral.sh/uv/install.sh | env UV_UNMANAGED_INSTALL="$INSTALL_DIR/bin" sh
  UV_BIN="$INSTALL_DIR/bin/uv"
fi

step "Installing TIMP verifying proxy into $VENV_DIR"
PKG_SPEC="timp-protocol[dcap] @ git+${REPO_URL}@${REPO_REF}#subdirectory=protocol"
if [[ -n "$UV_BIN" ]]; then
  if ! python_ok "$VENV_DIR/bin/python"; then
    set_old_venv_aside
    "$UV_BIN" venv --python "$UV_PYTHON_REQUEST" "$VENV_DIR"
  fi
  "$UV_BIN" pip install --python "$VENV_DIR/bin/python" --upgrade "$PKG_SPEC"
else
  if ! python_ok "$VENV_DIR/bin/python"; then
    set_old_venv_aside
    "$PY_BIN" -m venv "$VENV_DIR"
  fi
  "$VENV_DIR/bin/pip" install --upgrade pip
  "$VENV_DIR/bin/pip" install --upgrade "$PKG_SPEC"
fi
ln -sf "$VENV_DIR/bin/timp" "$BIN_DIR/timp"

step "Installing SHA-256-verified NVIDIA nvattest 2.1.0 ($OS/$ARCH)"
if [[ "$OS/$ARCH" == "Darwin/arm64" ]]; then
  curl -fsSL "$MACOS_NVAT_URL" -o "$TMP/nvattest.tar.gz"
  sha256_check "$MACOS_NVAT_SHA256" "$TMP/nvattest.tar.gz"
  tar -xzf "$TMP/nvattest.tar.gz" -C "$TMP"
  install -m 0755 "$TMP/nvattest" "$VENV_DIR/bin/nvattest"
  install -m 0755 "$TMP/nvattest" "$BIN_DIR/nvattest"
else
  curl -fsSL "$LINUX_NVAT_URL" -o "$TMP/libnvat.tar.xz"
  sha256_check "$LINUX_NVAT_SHA256" "$TMP/libnvat.tar.xz"
  mkdir -p "$TMP/nvat" "$VENV_DIR/lib"
  tar -xJf "$TMP/libnvat.tar.xz" --strip-components=1 -C "$TMP/nvat"
  cp -a "$TMP/nvat/lib/libnvat.so"* "$VENV_DIR/lib/"
  install -m 0755 "$TMP/nvat/bin/nvattest" "$VENV_DIR/bin/nvattest.real"
  cat > "$VENV_DIR/bin/nvattest" <<WRAP
#!/usr/bin/env bash
export LD_LIBRARY_PATH="$VENV_DIR/lib:\${LD_LIBRARY_PATH:-}"
exec "$VENV_DIR/bin/nvattest.real" "\$@"
WRAP
  chmod 0755 "$VENV_DIR/bin/nvattest"
  ln -sf "$VENV_DIR/bin/nvattest" "$BIN_DIR/nvattest"
fi

step "Verifying installation"
"$VENV_DIR/bin/python" -I -c 'import ckzg, eth_account, web3' || die "the Python packages in $VENV_DIR do not load"
"$VENV_DIR/bin/nvattest" version
"$VENV_DIR/bin/timp" --help >/dev/null

printf '\nTIMP verifier installed!\n'
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  printf 'Note: add %s to your PATH to run `timp` directly in your shell.\n' "$BIN_DIR"
fi
if ! command -v npx >/dev/null 2>&1; then
  printf 'Note: Node.js 20+ (npx) is needed to run Typo (https://nodejs.org).\n'
fi
printf '\nNext:\n'
printf '  1. Run Typo:       npx -y free-typo-code\n'
printf '  2. Inside Typo:    /timp setup   (creates your Base wallet + QR code)\n'
printf '  3. Fund wallet:    $1-$5 USDC + ~$0.05 ETH (gas) on Base\n'
printf '  4. Switch to TIMP: /model  or  npx -y free-typo-code --provider timp\n'
