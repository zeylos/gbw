#!/bin/bash
# Build rbw 1.15.0 in Docker and copy the binaries to test/oracle/bin.
# The SHA-256 of both binaries is in test/docker/rbw.sha256. A rebuild does not give the same hashes
# (the build is not reproducible), so the file is the record of the local build: the script compares the
# binaries only with this file. A mismatch means that a binary changed after the build: the script
# warns, builds again and writes the new hashes. Review the change of rbw.sha256 in the diff.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin=$here/../oracle/bin
sums=$here/rbw.sha256
image=gbw-rbw-oracle:1.15.0

force=0
[ "${1:-}" = "--force" ] && force=1

record() {
  (cd "$bin" && sha256sum rbw rbw-agent) >"$sums"
  echo "recorded the SHA-256 of the binaries in $sums"
}

if [ "$force" = 0 ] && [ -x "$bin/rbw" ] && [ -x "$bin/rbw-agent" ] \
  && [ "$("$bin/rbw" --version 2>/dev/null)" = "rbw 1.15.0" ]; then
  if [ ! -f "$sums" ]; then
    record
    echo "oracle binaries are current"
    exit 0
  fi
  if (cd "$bin" && sha256sum --check --quiet "$sums"); then
    echo "oracle binaries are current"
    exit 0
  fi
  echo "WARNING: the binaries do not match $sums: building again" >&2
fi

docker build --network host -f "$here/Dockerfile.rbw" -t "$image" "$here"
mkdir -p "$bin"
cid=$(docker create "$image" /rbw)
trap 'docker rm -f "$cid" >/dev/null' EXIT
docker cp "$cid:/rbw" "$bin/rbw"
docker cp "$cid:/rbw-agent" "$bin/rbw-agent"
chmod 0755 "$bin/rbw" "$bin/rbw-agent"
"$bin/rbw" --version
record
