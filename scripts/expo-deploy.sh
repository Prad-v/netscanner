#!/usr/bin/env bash
# Start the laptop agent and launch the Expo Go companion (QR) for iPhone.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PORT="${AGENT_HOST_PORT:-18080}"
EXPO_DIR="mobile/expo"

"$ROOT/scripts/prepare-local-env.sh"

LAN_IP="$("$ROOT/scripts/lan-ip.sh" || true)"
if [[ -z "${LAN_IP:-}" ]]; then
  echo "error: no LAN IP found. Connect this Mac to the same Wi‑Fi as your iPhone."
  exit 1
fi

TOKEN="$(grep -E '^NETSCANNER_API_TOKEN=' .env | cut -d= -f2- || true)"

echo "==> Starting scanner agent on laptop (LAN-reachable)…"
docker compose up --build -d scanner-agent docs-site

echo "==> Waiting for agent health…"
for i in {1..30}; do
  if curl -sf "http://127.0.0.1:${PORT}/health" >/dev/null; then
    break
  fi
  sleep 1
  if [[ "$i" -eq 30 ]]; then
    echo "error: agent did not become healthy on localhost:${PORT}"
    exit 1
  fi
done

DASHBOARD_URL="http://${LAN_IP}:${PORT}"
export EXPO_PUBLIC_NETSCANNER_URL="$DASHBOARD_URL"
export EXPO_PUBLIC_NETSCANNER_TOKEN="$TOKEN"

echo ""
echo "Agent ready on LAN:"
echo "  Dashboard / API: $DASHBOARD_URL"
echo "  User guide:      http://${LAN_IP}:8088"
echo ""
echo "Prefer native install?  make device"
echo "Expo Go: scan the QR code below (same Wi‑Fi)."
echo ""

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  echo "Node/npm not found — use: make device"
  exit 1
fi

if [[ ! -d "$EXPO_DIR/node_modules" ]]; then
  echo "==> Installing Expo companion dependencies…"
  (cd "$EXPO_DIR" && npm install)
fi

cd "$EXPO_DIR"
exec npx expo start --lan
