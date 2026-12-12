#!/usr/bin/env bash
# Generates the man pages for the release archives. GOOS and GOARCH are empty so that the program runs on the host when a cross build sets them.
set -euo pipefail

cd "$(dirname "$0")/.."
rm -rf man
mkdir man
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
GOOS='' GOARCH='' SOURCE_DATE_EPOCH="$epoch" go run ./scripts/genman man
gzip -9n man/*.1
