#!/usr/bin/env bash
# Push NETSCANNER_DISCOVERY_INTERVAL_SEC from .env into agent Settings (SQLite).
# Safe to run repeatedly after the agent is healthy.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PORT="${AGENT_HOST_PORT:-18080}"
BASE="http://127.0.0.1:${PORT}"
TOKEN="$(grep -E '^NETSCANNER_API_TOKEN=' .env | cut -d= -f2- || true)"
INTERVAL="$(grep -E '^NETSCANNER_DISCOVERY_INTERVAL_SEC=' .env | cut -d= -f2- || true)"
[[ "${INTERVAL}" =~ ^[0-9]+$ ]] || INTERVAL=1800
[[ -n "${TOKEN}" ]] || { echo "missing API token"; exit 1; }

python3 - <<PY
import json, urllib.request
token = """${TOKEN}"""
interval = int("${INTERVAL}")
req = urllib.request.Request(
    "${BASE}/api/v1/settings",
    data=json.dumps({"discovery_interval_sec": interval}).encode(),
    headers={"X-API-Token": token, "Content-Type": "application/json"},
    method="PUT",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    body = json.load(resp)
settings = body.get("settings") or body
print(f"Synced discovery_interval_sec={settings.get('discovery_interval_sec')} ({interval // 60} min)")
PY
