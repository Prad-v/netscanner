#!/usr/bin/env bash
# Always-on host discovery loop for Mac/Pi (Docker Desktop can't see real ARP well).
# Interval comes from agent Settings (discovery_interval_sec), then .env, then 1800 (30m).
# Usage: ./scripts/host-discover-loop.sh [interval_seconds_override]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PORT="${AGENT_HOST_PORT:-18080}"
BASE="http://127.0.0.1:${PORT}"

read_env_interval() {
  local from_env=""
  if [[ -f .env ]]; then
    from_env="$(grep -E '^NETSCANNER_DISCOVERY_INTERVAL_SEC=' .env | cut -d= -f2- || true)"
  fi
  if [[ -n "${from_env}" && "${from_env}" =~ ^[0-9]+$ ]]; then
    echo "${from_env}"
  else
    echo "1800"
  fi
}

read_agent_interval() {
  local token=""
  if [[ -f .env ]]; then
    token="$(grep -E '^NETSCANNER_API_TOKEN=' .env | cut -d= -f2- || true)"
  fi
  [[ -z "${token}" ]] && return 1
  python3 - <<PY 2>/dev/null || return 1
import json, urllib.request
req = urllib.request.Request(
    "${BASE}/api/v1/settings",
    headers={"X-API-Token": """${token}"""},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    data = json.load(resp)
val = int(data.get("discovery_interval_sec") or 0)
print(val if val >= 30 else 1800)
PY
}

resolve_interval() {
  if [[ -n "${1:-}" && "${1}" =~ ^[0-9]+$ ]]; then
    echo "$1"
    return
  fi
  local agent_val=""
  agent_val="$(read_agent_interval || true)"
  if [[ -n "${agent_val}" && "${agent_val}" =~ ^[0-9]+$ ]]; then
    echo "${agent_val}"
    return
  fi
  read_env_interval
}

OVERRIDE="${1:-}"
INTERVAL="$(resolve_interval "${OVERRIDE}")"
echo "==> NetScanner host-discover loop (Ctrl+C to stop)"
echo "==> Interval source: agent Settings → .env → 1800; current=${INTERVAL}s ($(( INTERVAL / 60 ))m)"

while true; do
  INTERVAL="$(resolve_interval "${OVERRIDE}")"
  "$ROOT/scripts/prepare-local-env.sh" || true
  "$ROOT/scripts/host-discover.sh" || echo "discover failed; will retry"
  echo "==> Next scan in ${INTERVAL}s ($(( INTERVAL / 60 )) min)…"
  sleep "${INTERVAL}"
done
