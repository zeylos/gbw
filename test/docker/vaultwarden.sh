#!/bin/bash
# Control the local Vaultwarden test servers.
# Default service "vaultwarden" (1.37.5) listens on http://127.0.0.1:8000.
# Service "passkey" (image "testing", passkey login) listens on http://127.0.0.1:8001.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
dc() { docker-compose -f "$here/compose.yaml" -p gbw-vw "$@"; }

cmd=${1:-}
case "${2:-default}" in
  default) svc=vaultwarden; url=http://127.0.0.1:8000 ;;
  passkey) svc=vaultwarden-passkey; url=http://127.0.0.1:8001 ;;
  *) echo "usage: $0 up|down|reset|status|wait [passkey]" >&2; exit 2 ;;
esac

wait_alive() {
  for _ in $(seq 1 120); do
    curl -fs "$url/alive" >/dev/null 2>&1 && return 0
    sleep 1
  done
  echo "vaultwarden did not answer on $url/alive" >&2
  return 1
}

case "$cmd" in
  up) dc up -d "$svc" ;;
  down) dc rm -s -f -v "$svc" ;;
  reset) dc rm -s -f -v "$svc"; dc up -d "$svc"; wait_alive ;;
  status) dc ps "$svc"; curl -fs "$url/alive" >/dev/null 2>&1 && echo "alive" || echo "not alive" ;;
  wait) wait_alive ;;
  *) echo "usage: $0 up|down|reset|status|wait [passkey]" >&2; exit 2 ;;
esac
