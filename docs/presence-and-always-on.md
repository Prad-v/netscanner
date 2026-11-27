# Presence history & always-on agent

## Presence timeline

Each discovery/ingest records an hourly `PresenceSample` per device (`online` + sample count).

- `GET /api/v1/devices/{id}/presence?days=7`
- Included on `GET /api/v1/devices/{id}/detail` as `presence[]`
- Dashboard **Details** shows a green/red hourly strip (“who was home”)

Soft-replace **keeps** same-subnet devices when they go offline (events + presence survive). Out-of-subnet leftovers (e.g. demo `10.255` → live `192.168`) are pruned.

Retention: `NETSCANNER_PRESENCE_DAYS` (default 14). Event retention remains `NETSCANNER_HISTORY_DAYS`.

## Last successful LAN scan

Overview fields:

- `last_scan_at`, `last_scan_source` (`host-discover` | `agent-discovery`)
- `last_scan_count`, `last_scan_subnet`

Shown in the dashboard network meta line.

## Always-on Mac / Pi

Docker Desktop on Mac cannot see real ARP neighbors reliably. Patterns:

| Host | Command |
|------|---------|
| Mac laptop | `make local` then `make watch-discover` (interval from Settings / `.env`, default 30m) |
| Raspberry Pi / Linux | `make host-pi` (host networking) + `make watch-discover` or a systemd timer |

Set interval in **Dashboard → Settings** (`discovery_interval_sec`, e.g. `1800` for 30 minutes) or `NETSCANNER_DISCOVERY_INTERVAL_SEC` in `.env`.

Compose overlay: `docker-compose.host.yml` (`network_mode: host`).

## Router-backed inventory

When `NETSCANNER_FIREWALL_PROVIDER` is `unifi` or `opnsense` and URL/key are set, NetScanner merges router client/DHCP lists into discovery (`NETSCANNER_ROUTER_INVENTORY=true` by default).

## Wi‑Fi checklist & wireless

See [wifi-and-wireless.md](wifi-and-wireless.md) for live status, AP inventory, signal history, and unknown-client alerts.

Quick checklist:

```bash
NETSCANNER_WIFI_SSID=MyHome
NETSCANNER_WIFI_SECURITY=wpa3
NETSCANNER_WIFI_GUEST_SSIDS=Guest,IoT
NETSCANNER_WIFI_EXPECTED_SSIDS=MyHome
```

`make local` / prepare-local-env best-effort fills SSID on macOS.

## ntfy alerts

```bash
NETSCANNER_NOTIFY_WEBHOOK_URL=https://ntfy.sh/your-private-netscanner-topic
```

Join/leave/online events POST JSON to that URL.
