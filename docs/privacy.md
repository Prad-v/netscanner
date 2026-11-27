# Privacy

NetScanner is **local-first**. Scanning and inventory stay on the agent host (laptop / Pi) in SQLite under `NETSCANNER_DATA_DIR`.

## What is stored

| Data | Where | Purpose |
|------|--------|---------|
| Device inventory (IP, MAC, hostnames, labels, trust) | SQLite `devices` | Home visibility |
| MAC history / `stable_id` | SQLite | Identity across MAC randomization |
| Presence samples, events, findings, scan runs | SQLite | Timeline & health |
| Firewall action audit | SQLite | Accountability |
| Household users (password hashes) | SQLite | Multi-user JWT |
| Push token registrations | SQLite | Companion notify routing |
| WAN samples | SQLite | Edge health |

## What can leave the LAN

Only when **you** configure it:

- **Notify webhook** (`notify_webhook_url` / ntfy) — join/leave/online + optional health reports
- **Backup webhook** — encrypted roster blobs (labels/trust/owners), not packet captures
- **MQTT** — roster/online JSON to a broker you specify (typically LAN)
- **WAN checks** — DNS resolve + HTTPS/TCP latency to `wan_check_host` / `wan_check_dns`

Webhook payloads can be signed with `webhook_secret` (`X-NetScanner-Signature`).

## What we do not do

- No NetScanner SaaS cloud account in this product build
- No sale of fingerprint databases
- No exploit payloads or off-LAN port scanning of arbitrary targets
- Companion apps talk only to **your** agent URL

## Retention

`history_days` / `presence_days` prune events, presence samples, and scan runs. Export/delete the SQLite file to wipe inventory.

## Roster sync

`GET /api/v1/sync/export` produces an encrypted blob of labels and trust flags. Import restores labels onto existing devices by `stable_id` / MAC — it does not invent ghost hosts.
