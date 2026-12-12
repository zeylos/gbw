#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
allowlist=scripts/deps-allowlist.txt
status=0

while read -r mod _; do
	if ! grep -qxF "$mod" "$allowlist"; then
		echo "check-deps: module not in allowlist: $mod" >&2
		status=1
	fi
done < <(go list -m all)

# With CGO_ENABLED=0, go list hides the cgo files. Enable cgo for the listing only.
cgo=$(CGO_ENABLED=1 go list -deps -f '{{if and .CgoFiles (not .Standard)}}{{.ImportPath}}{{end}}' ./...)
if [ -n "$cgo" ]; then
	echo "check-deps: packages with cgo files:" >&2
	echo "$cgo" >&2
	status=1
fi

deps=$(go list -deps ./cmd/gbw)
if grep -qE 'spf13/cobra/doc|go-md2man|blackfriday' <<<"$deps"; then
	echo "check-deps: ./cmd/gbw links the man page generator" >&2
	status=1
fi

exit "$status"
