# Usage

## Local (laptop) — Fing-style auto discovery

```bash
make local
```

This will:

1. Auto-detect your Mac Wi‑Fi IP and `/24` subnet (no prompt)
2. Start the Dockerized agent + docs site
3. Run host ARP + reachability discovery and ingest live devices

- Dashboard: http://localhost:18080  
- User guide: http://localhost:8088  

Paste `NETSCANNER_API_TOKEN` from `.env` once in the UI. Re-scan anytime with `make discover`.

Use the dashboard **Settings** page (section tabs: Network, Cadence, Firewall, Retention, Probes, Alerts, Demo, Users) to change subnet, cadence, enrichment probes, alerts, firewall, and demo flags — values persist in SQLite (`app_settings`). **Health** / **Timeline** cover weekly-style reports and investigation. Use **IDS check** after trusting devices and running an exposure scan to catch port drift, ARP conflicts, and DNS anomalies. See [settings-and-sqlite.md](settings-and-sqlite.md), [commercial-features.md](commercial-features.md), and [ids.md](ids.md).

The dashboard **home** opens with a quick-insights strip: network pulse (healthy / attention / risk), Needs attention, Recent activity (24h), and a Network snapshot (Wi‑Fi, WAN, last scan). Clickable metric filters, the device inventory table, findings, IDS, and exposures sit below. Also included: live status chip, slide-over device drawer, toast feedback, and auto-refresh every 45s while the Dashboard tab is open. Pulse fields are also on `GET /api/v1/overview` (`pulse_level`, `attention_items`).

Discovery merges host ARP with Bonjour (`dns-sd`) and DHCP lease hostnames (local file and/or UniFi/OPNsense), then enriches vendors/types. From the dashboard you can rename devices, filter/search, ping/traceroute/WoL, quarantine/pause via firewall adapters, and export JSON/CSV. Optional join/leave webhooks: `NETSCANNER_NOTIFY_WEBHOOK_URL`. See [tools-and-export.md](tools-and-export.md) and [alerts-and-names.md](alerts-and-names.md).

Demo mode is off by default. CI still uses `NETSCANNER_FORCE_DEMO=true`.

## iPhone

Phones do not run the LAN scanner. Companions talk to the home agent API only.

### Install on iPhone (`make device`)

1. Unlock the iPhone, tap **Trust**, enable **Developer Mode**.
2. Plug in USB (or use wireless debugging) — same Wi‑Fi as the Mac.
3. Run `make device` — builds, installs, and launches the native SwiftUI app with agent URL + token baked in.
4. Allow Local Network access when prompted.

See [ios-companion.md](ios-companion.md). Overrides: `IOS_DEVICE_UDID`, `NETSCANNER_DEVELOPMENT_TEAM`.

### Xcode (`make ios`) / Expo (`make expo`)

- `make ios` — open the project for manual Run / debugging.
- `make expo` — Expo Go QR (requires Node/npm).

### Full LAN visibility on a Mac

Docker Desktop networking may hide real ARP neighbors. For production-like home scanning:

1. Run the agent with host networking (Linux) or on the Mac host / a Raspberry Pi on the LAN.
2. Set `NETSCANNER_SUBNET` (or Settings → Subnets) to one or more CIDRs, e.g. `192.168.1.0/24, 192.168.86.0/24`.
3. Confirm consent.

When no neighbors are visible, the agent falls back to **synthetic demo hosts** so the UI and APIs remain testable.

## Scan interval (default 30 minutes)

Configure LAN discovery cadence in either place (same setting):

1. **Dashboard → Settings → Cadence** tab — presets for 15 / 30 / 60 min / 2 hours  
2. **`.env`**: `NETSCANNER_DISCOVERY_INTERVAL_SEC=1800`

`make local` syncs the `.env` value into Settings. `make watch-discover` re-reads Settings each cycle (fallback: `.env`, then 1800).

## Always-on discover

```bash
make watch-discover   # loop host ARP/mDNS ingest on the configured interval
make host-pi          # Linux/Pi host-network agent (docker-compose.host.yml)
make deploy-pi        # from Mac: build arm64 image + install on a Pi over SSH
```

See [raspberry-pi.md](raspberry-pi.md) for `PI_HOST` / `PI_USER` / `PI_PASSWORD` usage.

## Tests

```bash
docker compose --profile test run --rm test
```

## Helm

```bash
helm upgrade --install netscanner ./helm/netscanner -f helm/netscanner/values-dev.yaml
```

Production: use `values-prod.yaml` and inject secrets externally — never commit credentials.

## Mobile companions

See `mobile/README.md`, [ios-companion.md](ios-companion.md), and [jwt-auth.md](jwt-auth.md). Point the companion at `http://<agent-lan-ip>:18080` (laptop Compose) or `:8080` (Pi / host), paste the API token once — the app exchanges it for JWT Bearer tokens.
