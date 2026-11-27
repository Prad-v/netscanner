# Deploy on Raspberry Pi

Always-on agent for real LAN ARP / neighbor visibility (better than Docker Desktop on a Mac).

## Requirements

- Raspberry Pi OS / Debian **64-bit** (`aarch64`)
- Pi on the same Wi‑Fi/LAN you want to scan
- SSH access with `sudo`
- ~1 GB RAM minimum (2 GB+ preferred)

## One-command deploy (from your Mac)

On the Mac (same LAN as the Pi), with Docker Desktop running:

```bash
cp .env.example .env   # set NETSCANNER_API_TOKEN if needed
PI_HOST=192.168.86.29 PI_USER=cisco PI_PASSWORD='your-password' make deploy-pi
```

This will:

1. Build `netscanner/scanner-agent:local` for `linux/arm64` on the Mac  
2. `rsync` the repo to `~/netscanner` on the Pi  
3. Install Docker on the Pi if missing  
4. Load the image and start:
   - `scanner-agent` with **host networking** (`docker-compose.host.yml`) on port **8080**
   - `docs-site` on port **8088**

Open:

- Dashboard: `http://<pi-ip>:8080`
- User guide: `http://<pi-ip>:8088`

Paste `NETSCANNER_API_TOKEN` from `.env` into the UI.

## Manual deploy on the Pi

```bash
# on the Pi
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER   # then log out/in
git clone <repo> ~/netscanner && cd ~/netscanner
cp .env.example .env            # set token + NETSCANNER_SUBNET=192.168.x.0/24
docker compose -f docker-compose.yml -f docker-compose.host.yml up --build -d scanner-agent
docker compose up -d docs-site
```

## Why host networking?

On Linux, `network_mode: host` lets the agent read real `ip neigh` / ARP tables. Bridge networking often hides LAN neighbors (same class of problem as Docker Desktop on macOS).

## Cadence on a small Pi

Deploy sets lower exposure concurrency (`8`) and a **30‑minute** discovery interval (`NETSCANNER_DISCOVERY_INTERVAL_SEC=1800`). Adjust in `~/netscanner/.env` or Dashboard → Settings on the Pi.

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| SSH permission denied | Confirm username/password on the console; enable `PasswordAuthentication` |
| No devices | Check `NETSCANNER_SUBNET` matches the Pi Wi‑Fi `/24`; confirm consent in UI |
| OOM during build | Prefer `make deploy-pi` (builds on Mac); avoid `--build` on 1 GB Pis |
| Port 8080 busy | Stop other services or change `NETSCANNER_PORT` + host compose |

See also [Presence & always-on](presence-and-always-on.md) and [Troubleshooting](troubleshooting.md).
