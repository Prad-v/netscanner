#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ok=0
fail=0

check() {
  local label="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "OK   $label"
    ok=$((ok + 1))
  else
    echo "MISS $label"
    fail=$((fail + 1))
  fi
}

echo "NetScanner doctor"
echo "-----------------"
check "docker" command -v docker
check "docker compose" docker compose version
check "node (for make expo)" command -v node
check "npm" command -v npm
check "xcodebuild (for make device / ios)" command -v xcodebuild
check "xcodegen (optional, regenerate iOS project)" command -v xcodegen
check "Apple Development cert (device signing)" security find-identity -v -p codesigning
check ".env present" test -f "$ROOT/.env"
check "LAN IP" "$ROOT/scripts/lan-ip.sh"
check "iOS Xcode project" test -d "$ROOT/mobile/ios/NetScanner.xcodeproj"

if "$ROOT/scripts/lan-ip.sh" >/dev/null 2>&1; then
  echo "LAN  $($ROOT/scripts/lan-ip.sh)"
fi

echo ""
echo "Summary: $ok ok, $fail missing"
[[ "$fail" -eq 0 ]]
