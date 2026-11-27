#!/usr/bin/env bash
# Start the laptop agent and open the native SwiftUI iOS companion in Xcode.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PORT="${AGENT_HOST_PORT:-18080}"
IOS_DIR="mobile/ios"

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

if [[ ! -d "$IOS_DIR/NetScanner.xcodeproj" ]]; then
  if ! command -v xcodegen >/dev/null 2>&1; then
    echo "error: NetScanner.xcodeproj missing and xcodegen not installed."
    echo "Install with: brew install xcodegen"
    exit 1
  fi
  echo "==> Generating Xcode project…"
  (cd "$IOS_DIR" && xcodegen generate)
fi

echo ""
echo "Agent ready on LAN:"
echo "  Dashboard / API: $DASHBOARD_URL"
echo "  User guide:      http://${LAN_IP}:8088"
echo "  API token:       $TOKEN"
echo ""
echo "Xcode opened for manual Run / debugging."
echo "  Prefer one-shot install?  make device"
echo "  Agent URL:   $DASHBOARD_URL"
echo "  API token:   $TOKEN"
echo ""
echo "Allow Local Network access when iOS prompts."
echo "Keep this Mac and iPhone on the same Wi‑Fi."
echo ""

open "$IOS_DIR/NetScanner.xcodeproj"
