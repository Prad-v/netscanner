#!/usr/bin/env bash
# Print the primary LAN IPv4 address for this Mac (empty if none).
set -euo pipefail

if command -v ipconfig >/dev/null 2>&1; then
  for iface in en0 en1 en2 en3; do
    ip="$(ipconfig getifaddr "$iface" 2>/dev/null || true)"
    if [[ -n "${ip:-}" ]]; then
      echo "$ip"
      exit 0
    fi
  done
fi

# Fallback: route get
if command -v route >/dev/null 2>&1; then
  ip="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}' | xargs -I{} ipconfig getifaddr {} 2>/dev/null || true)"
  if [[ -n "${ip:-}" ]]; then
    echo "$ip"
    exit 0
  fi
fi

exit 1
