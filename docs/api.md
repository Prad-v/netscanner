# API reference

Base URL: `http://<agent-host>:8080`

Protected `/api/v1/*` routes (except auth health) accept either:

```http
X-API-Token: <NETSCANNER_API_TOKEN>
```

or a short-lived JWT:

```http
Authorization: Bearer <access_token>
```

Mobile clients should bootstrap JWT sessions via `/api/v1/auth/token`. See [jwt-auth.md](jwt-auth.md).

## Health

`GET /health` — unauthenticated liveness.

## Auth (JWT)

- `GET /api/v1/auth/health` — JWT enabled + TTLs (public)
- `POST /api/v1/auth/token` — exchange `X-API-Token` for access + refresh JWTs
- `POST /api/v1/auth/refresh` — rotate tokens with a refresh JWT

## Consent

- `GET /api/v1/consent`
- `POST /api/v1/consent` body:

```json
{
  "own_network_confirmed": true,
  "subnet_scope": "192.168.1.0/24, 192.168.86.0/24"
}
```

Public/non-RFC1918 subnets are rejected. Multiple private CIDRs may be comma / space / semicolon separated.

## Overview & inventory

- `GET /api/v1/overview` — counters plus home pulse (`pulse_level`, `pulse_label`, `pulse_summary`, `attention_count`, `attention_items`) for the quick-insights dashboard
- `GET /api/v1/devices`
- `GET /api/v1/devices/{id}`
- `GET /api/v1/devices/{id}/detail` — Fing-like detail (+ presence strip, exposures, events)
- `GET /api/v1/devices/{id}/presence?days=7` — hourly online/offline samples
- `PATCH /api/v1/devices/{id}` — `{ "display_name": "Kid iPad", "owner": "Alex", "is_known": true, "is_trusted": true, "notes": "..." }`
- `GET /api/v1/wifi/status` — live Wi‑Fi association (SSID/BSSID/security/channel/band)
- `GET /api/v1/wifi/checklist` — defensive Wi‑Fi hardening checklist (uses live status when available)
- `GET /api/v1/wifi/access-points?refresh=false` — own AP inventory (UniFi)
- `GET /api/v1/devices/{id}/signal?hours=48` — wireless signal / roam samples
- Device list/detail include `link_type`, `wifi_ssid`, `wifi_ap`, `wifi_signal`, `wifi_channel`, `wifi_band`
- `GET /api/v1/devices/{id}/exposures`
- `GET /api/v1/exposures`
- `GET /api/v1/findings`
- `PATCH /api/v1/findings/{id}` — `{ "status": "acked" }`
- `GET /api/v1/events?limit=100`

## Settings (SQLite-backed)

- `GET /api/v1/settings` — runtime config from `app_settings` (seeded from env)
- `PUT /api/v1/settings` — update host/port/subnet/cadence/firewall/demo flags, enrichment probes, notify/MQTT/WAN/sync fields (admin)
- `POST /api/v1/devices/{id}/disposition` — `trust` | `guest` | `block`
- `POST /api/v1/push/register` — companion notify token
- `GET /api/v1/reports/health` — network health report
- `GET /api/v1/timeline` — investigation feed
- `POST /api/v1/wan/sample` — run WAN/DNS check now
- `GET /api/v1/ids/status` — run IDS-lite checks (ARP/DHCP/DNS + anomaly rescore)
- `POST /api/v1/ids/baseline` — capture port baselines for trusted devices missing one (admin)
- `GET|POST|PATCH|DELETE /api/v1/users` — household users (admin)
- `GET /api/v1/sync/export` · `POST /api/v1/sync/import` — encrypted roster backup

See [settings-and-sqlite.md](settings-and-sqlite.md).

## Scans

- `POST /api/v1/scans/discovery` — discover + enrich (also writes `scan_runs`)
- `POST /api/v1/scans/enrich` — re-run device fingerprinting
- `POST /api/v1/scans/exposure`
- `GET /api/v1/scans?limit=50` — persisted scan history

## Tools

- `POST /api/v1/devices/{id}/tools/ping`
- `POST /api/v1/devices/{id}/tools/traceroute`
- `POST /api/v1/devices/{id}/tools/wol`

## Export

- `GET /api/v1/export/devices?format=json`
- `GET /api/v1/export/devices?format=csv`

## Firewall

`POST /api/v1/firewall/actions`

```json
{
  "action": "block_ip",
  "device_id": 1,
  "target": "192.168.1.50",
  "reason": "Unknown device",
  "confirm": true
}
```

Actions: `block_ip`, `unblock_ip`, `quarantine_mac`, `unquarantine_mac`, `pause_mac`, `unpause_mac`.

With `confirm: false`, the action is stored as `proposed` only.

## Alerts

Set `NETSCANNER_NOTIFY_WEBHOOK_URL` for join/leave JSON webhooks. See [alerts-and-names.md](alerts-and-names.md).
