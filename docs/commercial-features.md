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
- Home dashboard pulse (`pulse_level` / `attention_items` on `/overview`) summarizes unknowns, findings, IDS, exposures, and WAN for quick insights.

## Wireless visibility

- Live Wi‑Fi status (`/wifi/status`) from the agent host.
- Checklist uses live encryption / SSID / unknown-wireless / AP counts.
- Device `link_type` + SSID/AP/signal/band from UniFi inventory.
- AP inventory (`/wifi/access-points`) and per-device signal timeline.
- Alerts for unknown wireless clients and unexpected SSID association.
- See [wifi-and-wireless.md](wifi-and-wireless.md).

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

## IDS-lite

Defensive intrusion signals (port drift on trusted devices, roster `anomaly_score`, ARP conflicts, DHCP listener hints, DNS failures). See [ids.md](ids.md).
