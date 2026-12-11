#!/usr/bin/env bash
# Generates the shell completions for the release archives. GOOS and GOARCH are empty so that the program runs on the host when a cross build sets them.
set -euo pipefail

cd "$(dirname "$0")/.."
rm -rf completions
mkdir completions
for shell in bash zsh fish; do
	GOOS= GOARCH= go run ./cmd/gbw gen-completions "$shell" >"completions/gbw.$shell"
done
