#!/usr/bin/env bash
# Deploy NetScanner to a Raspberry Pi (Docker Compose + host networking).
#
#   PI_HOST=192.168.86.29 PI_USER=cisco PI_PASSWORD='…' ./scripts/deploy-pi.sh
#
# Builds the arm64 agent image on this machine, rsyncs the repo, loads the
# image on the Pi, and starts scanner-agent (host network) + docs-site.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PI_HOST="${PI_HOST:-192.168.86.29}"
PI_USER="${PI_USER:-cisco}"
PI_PASSWORD="${PI_PASSWORD:-}"
PI_DIR_REMOTE="netscanner"
AGENT_PORT="${AGENT_PORT:-8080}"
DOCS_PORT="${DOCS_PORT:-8088}"
IMAGE_TAR="/tmp/netscanner-agent-arm64.tar.gz"
REMOTE_HELPER="/tmp/netscanner-pi-remote.sh"

SSH_BASE=( -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=15 )

if [[ -z "$PI_PASSWORD" ]]; then
  echo "error: set PI_PASSWORD (or use ssh keys and leave PI_PASSWORD empty after adapting this script)"
  exit 1
fi

if [[ ! -f .env ]]; then
  cp .env.example .env
fi

TOKEN="$(grep -E '^NETSCANNER_API_TOKEN=' .env | cut -d= -f2- || true)"
if [[ -z "$TOKEN" || "$TOKEN" == "change-me-to-a-long-random-token" ]]; then
  echo "error: set a real NETSCANNER_API_TOKEN in .env"
  exit 1
fi

IFS=. read -r a b c _ <<<"$PI_HOST"
PI_SUBNET="${PI_SUBNET:-${a}.${b}.${c}.0/24}"

ssh_expect() {
  # Usage: ssh_expect <remote command...>
  local cmd="$*"
  expect <<EOF
set timeout 1200
log_user 1
spawn ssh -tt ${SSH_BASE[*]} ${PI_USER}@${PI_HOST}
expect {
  -re "(?i)password:" { send -- "$PI_PASSWORD\r"; exp_continue }
  -re {[#\$] } {}
  timeout { puts "SSH connect timeout"; exit 1 }
}
send -- "$cmd\r"
expect {
  -re {(?i)password for|sudo} {
    send -- "$PI_PASSWORD\r"
    exp_continue
  }
  -re {__RC=([0-9]+)} {
    set rc \$expect_out(1,string)
    send -- "exit\r"
    expect eof
    exit \$rc
  }
  timeout { puts "remote timeout"; exit 1 }
  eof { exit 1 }
}
EOF
}

scp_expect() {
  local src="$1" dst="$2"
  expect <<EOF
set timeout 900
log_user 1
spawn scp ${SSH_BASE[*]} $src ${PI_USER}@${PI_HOST}:$dst
expect {
  -re "(?i)password:" { send -- "$PI_PASSWORD\r"; exp_continue }
  eof
}
catch wait result
exit [lindex \$result 3]
EOF
}

rsync_expect() {
  expect <<EOF
set timeout 900
log_user 1
spawn rsync -az --delete \
  --exclude .git --exclude node_modules --exclude mobile/expo/node_modules \
  --exclude .env.runtime --exclude .DS_Store \
  -e "ssh ${SSH_BASE[*]}" \
  ./ ${PI_USER}@${PI_HOST}:${PI_DIR_REMOTE}/
expect {
  -re "(?i)password:" { send -- "$PI_PASSWORD\r"; exp_continue }
  eof
}
catch wait result
exit [lindex \$result 3]
EOF
}

echo "==> Building agent image (linux/arm64 via Docker Desktop)"
docker compose build scanner-agent

echo "==> Saving image → ${IMAGE_TAR}"
docker save netscanner/scanner-agent:local | gzip -1 > "$IMAGE_TAR"
ls -lh "$IMAGE_TAR"

echo "==> Writing remote helper script"
cat > "$REMOTE_HELPER" <<'REMOTE'
#!/usr/bin/env bash
set -euo pipefail
PI_HOST="$1"
PI_SUBNET="$2"
TOKEN="$3"
AGENT_PORT="$4"
DOCS_PORT="$5"

cd "$HOME/netscanner"

if ! command -v docker >/dev/null 2>&1; then
  echo "Installing Docker…"
  curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
  sudo sh /tmp/get-docker.sh
  sudo usermod -aG docker "$USER"
fi

DOCKER=(docker)
if ! docker info >/dev/null 2>&1; then
  DOCKER=(sudo docker)
fi

echo "Loading agent image…"
gunzip -c /tmp/netscanner-agent-arm64.tar.gz | "${DOCKER[@]}" load

umask 077
cat > .env <<ENV
NETSCANNER_API_TOKEN=${TOKEN}
NETSCANNER_HOST=0.0.0.0
NETSCANNER_PORT=8080
NETSCANNER_DATA_DIR=/data
NETSCANNER_SUBNET=${PI_SUBNET}
NETSCANNER_OWN_NETWORK_CONFIRMED=true
NETSCANNER_DISCOVERY_INTERVAL_SEC=1800
NETSCANNER_EXPOSURE_INTERVAL_SEC=3600
NETSCANNER_MONITOR_INTERVAL_SEC=60
NETSCANNER_EXPOSURE_TIMEOUT_SEC=1.0
NETSCANNER_EXPOSURE_CONCURRENCY=8
NETSCANNER_FIREWALL_PROVIDER=mock
NETSCANNER_HISTORY_DAYS=90
NETSCANNER_LOG_LEVEL=INFO
NETSCANNER_FORCE_DEMO=false
NETSCANNER_SKIP_SWEEP=false
NETSCANNER_LOCAL_IP=${PI_HOST}
ENV

cp .env .env.runtime

"${DOCKER[@]}" compose -f docker-compose.yml -f docker-compose.host.yml up -d --no-build scanner-agent
"${DOCKER[@]}" compose up -d docs-site

for i in $(seq 1 45); do
  if curl -sf "http://127.0.0.1:${AGENT_PORT}/health" >/dev/null; then
    echo "agent healthy"
    break
  fi
  sleep 2
  if [[ $i -eq 45 ]]; then
    echo "agent failed to become healthy"
    "${DOCKER[@]}" compose -f docker-compose.yml -f docker-compose.host.yml logs --tail=100 scanner-agent || true
    echo __RC=1
    exit 1
  fi
done

"${DOCKER[@]}" compose -f docker-compose.yml -f docker-compose.host.yml ps || true
echo "Dashboard: http://${PI_HOST}:${AGENT_PORT}"
echo "Docs:      http://${PI_HOST}:${DOCS_PORT}"
echo __RC=0
REMOTE

# Substitute is done via args — but TOKEN in heredoc was quoted. Fix: pass as args only.
# The remote script reads TOKEN from argv — good. Rewrite .env generation to use argv vars (already does).

echo "==> Syncing repo to ${PI_USER}@${PI_HOST}:~/${PI_DIR_REMOTE}"
rsync_expect

echo "==> Copying image + helper"
scp_expect "$IMAGE_TAR" /tmp/netscanner-agent-arm64.tar.gz
scp_expect "$REMOTE_HELPER" /tmp/netscanner-pi-remote.sh

echo "==> Running remote install/start"
# Escape token for remote shell
TOK_Q=$(printf '%q' "$TOKEN")
ssh_expect "chmod +x /tmp/netscanner-pi-remote.sh && bash /tmp/netscanner-pi-remote.sh $(printf '%q' "$PI_HOST") $(printf '%q' "$PI_SUBNET") $TOK_Q $(printf '%q' "$AGENT_PORT") $(printf '%q' "$DOCS_PORT"); echo __RC=\$?"

echo ""
echo "Done."
echo "  Dashboard: http://${PI_HOST}:${AGENT_PORT}"
echo "  Docs:      http://${PI_HOST}:${DOCS_PORT}"
echo "  Token:     (NETSCANNER_API_TOKEN from local .env)"
echo "  Subnet:    ${PI_SUBNET}"
