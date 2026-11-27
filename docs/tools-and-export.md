# Device tools & inventory export

## Troubleshooting tools

Available on each device detail page (and via API). Targets must be RFC1918 private addresses.

| Tool | API | Notes |
|------|-----|--------|
| Ping | `POST /api/v1/devices/{id}/tools/ping` | ICMP reachability |
| Traceroute | `POST /api/v1/devices/{id}/tools/traceroute` | Path within the LAN/WAN edge |
| Wake-on-LAN | `POST /api/v1/devices/{id}/tools/wol` | Magic packet to device MAC |

These are defensive diagnostics only — no exploit payloads.

## Export

| Format | API |
|--------|-----|
| JSON | `GET /api/v1/export/devices?format=json` |
| CSV | `GET /api/v1/export/devices?format=csv` |

Dashboard buttons: **Export JSON** / **Export CSV**.

## Host mDNS (upgrade)

`make discover` / `make local` now browses Bonjour services on the Mac via `dns-sd` and merges AirPlay / Cast / HomeKit / printer hints into device records before agent enrichment.
