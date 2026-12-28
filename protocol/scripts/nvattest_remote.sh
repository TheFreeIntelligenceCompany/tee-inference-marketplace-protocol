#!/bin/sh
# `nvattest` for a computer that cannot run it (macOS): runs the one in the pinned provider image,
# over SSH, on a computer with Docker. Pass it as `--nvattest`. Same arguments and exit status.
set -eu
HOST=${NVATTEST_SSH_HOST:?name an SSH host that has Docker}
IMAGE=ghcr.io/thefreeintelligencecompany/timp-provider-gpu@sha256:6fb064aa46f66c83d894ad21eb72cbe2ade8280f1641ef56fef2ce15161f33ac
run() {
  ssh -o BatchMode=yes -o ConnectTimeout=15 "$HOST" \
    "export PATH=\$PATH:/opt/homebrew/bin:/usr/local/bin; docker info >/dev/null 2>&1 || colima start >/dev/null 2>&1; $1"
}
docker="docker run --rm -i --platform linux/amd64 --entrypoint"
file= args=
while [ $# -gt 0 ]; do
  case $1 in
    --gpu-evidence-file) file=$2; args="$args $1 /tmp/evidence.json"; shift 2 ;;
    *) args="$args $1"; shift ;;  # Words and hex only: nothing to quote.
  esac
done
if [ -n "$file" ]; then  # The evidence goes through stdin, so no file is left behind.
  run "$docker /bin/sh $IMAGE -c 'cat >/tmp/evidence.json; exec /usr/local/bin/nvattest $args'" <"$file"
else
  run "$docker /usr/local/bin/nvattest $IMAGE $args" </dev/null
fi
