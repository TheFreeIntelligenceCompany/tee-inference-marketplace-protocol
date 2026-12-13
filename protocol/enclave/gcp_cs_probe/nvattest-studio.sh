#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
buyer_arm="$script_dir/buyer-arm"
image="ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"

# This wrapper is intentionally limited to the buyer-local appraisal command.
if [ "$#" -ne 13 ] || [ "$1" != attest ] || [ "$2" != --device ] || [ "$3" != gpu ] ||
   [ "$4" != --verifier ] || [ "$5" != local ] ||
   [ "$6" != --gpu-evidence-source ] || [ "$7" != file ] ||
   [ "$8" != --gpu-evidence-file ] || [ "${10}" != --nonce ] ||
   [ "${12}" != --format ] || [ "${13}" != json ]; then
    printf '%s\n' 'usage: nvattest attest --device gpu --verifier local --gpu-evidence-source file --gpu-evidence-file FILE --nonce HEX --format json' >&2
    exit 2
fi
input_file=$9
nonce=${11}
case "$nonce" in *[!0-9a-fA-F]*|'') printf '%s\n' 'invalid nonce' >&2; exit 2 ;; esac
[ "${#nonce}" -eq 64 ] || { printf '%s\n' 'nonce must be 32 bytes of hex' >&2; exit 2; }
[ -f "$input_file" ] && [ ! -L "$input_file" ] || { printf '%s\n' 'evidence file must be a regular file' >&2; exit 2; }
input_file=$(cd -- "$(dirname -- "$input_file")" && pwd)/$(basename -- "$input_file")
[ -x "$buyer_arm/bin/nvattest" ] && [ -r "$buyer_arm/lib/libnvat.so.2.1.0" ] || {
    printf '%s\n' 'buyer NVAT 2.1.0 ARM64 layer is missing' >&2
    exit 127
}

# Stage exactly one read-only file beneath the Docker-shared project directory.
tmp_dir=$(mktemp -d "$script_dir/.nvattest.XXXXXX")
chmod 0700 "$tmp_dir"
trap 'rm -f "$tmp_dir/gpu-evidence.json"; rmdir "$tmp_dir"' EXIT HUP INT TERM
cp "$input_file" "$tmp_dir/gpu-evidence.json"
chmod 0400 "$tmp_dir/gpu-evidence.json"

ca=$("$script_dir/.venv/bin/python" -I -m certifi)
[ -r "$ca" ] || exit 1
docker run --rm --pull=never --platform linux/arm64 --network bridge \
    --read-only --cap-drop=ALL --security-opt no-new-privileges:true \
    --pids-limit 64 --ulimit core=0:0 \
    --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777 \
    -e HOME=/tmp -e LD_LIBRARY_PATH=/opt/nvat/lib \
    -v "$ca:/etc/ssl/certs/ca-certificates.crt:ro" \
    -v "$buyer_arm:/opt/nvat:ro" \
    -v "$tmp_dir/gpu-evidence.json:/tmp/gpu-evidence.json:ro" \
    "$image" /opt/nvat/bin/nvattest \
    attest --device gpu --verifier local --gpu-evidence-source file \
    --gpu-evidence-file /tmp/gpu-evidence.json --nonce "$nonce" --format json
