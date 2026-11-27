# Commercial feature pack

Defensive capabilities beyond basic discovery (excludes appliance SKU and licensing).

## Identity

- Each device gets a `stable_id` (UUID).
- `device_mac_history` records prior MACs.
- Soft-match links a new MAC when hostname / vendor / router client id agree (confidence score).

## Alerts

- Quiet hours, unknown-only mode, per-device mute.
- ntfy-friendly headers + optional HMAC signature.
- `POST /api/v1/push/register` stores companion tokens.

## Guided disposition

`POST /api/v1/devices/{id}/disposition` with `trust` | `guest` | `block` (+ `confirm` for firewall side effects).

## Health & WAN

- `GET /api/v1/reports/health` — Markdown + JSON report.
- Scheduler posts reports on `report_interval_sec`.
- WAN samples (`POST /api/v1/wan/sample`) feed overview + Wi‑Fi checklist.

## Timeline

`GET /api/v1/timeline` merges events, findings, firewall actions, and scans.

## Household users

Local `admin` / `viewer` users. JWT claims include `role`. Viewers are read-only on settings/firewall/disposition.

## Automation

- Signed webhooks (`NETSCANNER_WEBHOOK_SECRET`)
- Optional MQTT roster publish (`NETSCANNER_MQTT_URL`)
- Encrypted roster sync export/import

## Companions

- Expo Android path (`make expo` / `make device-android`)
- Mac menu bar (`make menubar`)
