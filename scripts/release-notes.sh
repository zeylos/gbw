#!/usr/bin/env bash
# Prints the CHANGELOG.md section of one version. Usage: release-notes.sh X.Y.Z
set -euo pipefail

cd "$(dirname "$0")/.."
version="${1:?usage: release-notes.sh X.Y.Z}"
version="${version#v}"

if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
	echo "release-notes: not a semantic version: $version" >&2
	exit 1
fi

notes=$(awk -v v="$version" '
	/^## \[/ {
		if (found) exit
		if (index($0, "## [" v "]") == 1) { found = 1; next }
	}
	/^\[[^]]+\]: / { if (found) exit }
	found { print }
' CHANGELOG.md)

if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
	echo "release-notes: CHANGELOG.md has no section for version $version" >&2
	exit 1
fi
printf '%s\n' "$notes"
