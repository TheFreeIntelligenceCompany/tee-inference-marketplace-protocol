#!/usr/bin/env bash
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
cache="$dir/../../.cache"
jar="$cache/tla2tools-1.7.4.jar"
mkdir -p "$cache"
if [[ ! -f "$jar" ]]; then
  curl -fsSL --retry 2 https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar -o "$jar.tmp"
  mv "$jar.tmp" "$jar"
fi
echo "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88  $jar" | shasum -a 256 -c - >/dev/null
jvm="${JAVA_BIN:-java}"
if [[ -z "${JAVA_BIN:-}" && -x /opt/homebrew/opt/openjdk/bin/java ]]; then
  jvm=/opt/homebrew/opt/openjdk/bin/java
fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp "$dir"/*.cfg "$dir"/*.tla "$tmp/"
cd "$tmp"
tlc() { "$jvm" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 1 -config "$1" Channels.tla; }
tlc Channels.cfg
counterexample() {
  local config="$1" invariant="$2"
  local code=0
  tlc "$config" > sensitivity.log 2>&1 || code=$?
  if [[ "$code" != 12 ]] || ! grep -q "Invariant $invariant is violated" sensitivity.log; then
    cat sensitivity.log
    exit 1
  fi
  echo "Expected counterexample in $config for $invariant."
}
counterexample WithoutArchive.cfg PaidDelivery
counterexample MissedDeadline.cfg AllArchivedPaidAtExit
