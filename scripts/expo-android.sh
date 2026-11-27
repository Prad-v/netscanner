#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC1091
source "$ROOT/scripts/prepare-local-env.sh" >/dev/null 2>&1 || true
cd "$ROOT/mobile/expo"
if [[ ! -d node_modules ]]; then
  npm install
fi
echo "Starting Expo for Android (agent http://127.0.0.1:18080)…"
exec npx expo start --android
