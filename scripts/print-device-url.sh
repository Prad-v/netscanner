#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${AGENT_HOST_PORT:-18080}"
OPEN_FLAG="${1:-}"

LAN_IP="$("$ROOT/scripts/lan-ip.sh" || true)"
if [[ -z "${LAN_IP:-}" ]]; then
  echo "Could not detect a LAN IP. Join Wi‑Fi, then retry."
  exit 1
fi

URL="http://${LAN_IP}:${PORT}"
TOKEN="$(grep -E '^NETSCANNER_API_TOKEN=' "$ROOT/.env" 2>/dev/null | cut -d= -f2- || true)"

echo "iPhone companion URL (same Wi‑Fi as this Mac):"
echo "  $URL"
echo ""
echo "1. On iPhone Safari open the URL above"
echo "2. Paste API token from .env (NETSCANNER_API_TOKEN)"
if [[ -n "$TOKEN" ]]; then
  echo "   token preview: ${TOKEN:0:4}…${TOKEN: -4}"
fi
echo "3. Optional: Share → Add to Home Screen"
echo ""

if [[ "$OPEN_FLAG" == "--open" ]]; then
  # Prefer opening on a connected iOS Simulator; physical device uses Safari manually / Expo.
  if command -v xcrun >/dev/null 2>&1; then
    if xcrun simctl list devices booted 2>/dev/null | grep -q Booted; then
      xcrun simctl openurl booted "$URL" && echo "Opened on booted iOS Simulator."
      exit 0
    fi
  fi
  open "$URL" || true
fi
