# Device recognition (Fing-like)

NetScanner enriches discovered hosts with manufacturer, type, and protocol hints.

## Sources (defensive only)

| Source | What it adds |
|--------|----------------|
| IEEE / Wireshark OUI (`manuf`) | Vendor / brand from MAC (skipped for randomized MACs) |
| Reverse DNS | Hostname |
| NetBIOS (UDP/137) | Windows-style names |
| SSDP / UPnP | Media devices, routers, IoT advertisements |
| mDNS / Bonjour | Apple / Cast / printer service names (best-effort) |
| Host `dns-sd` browse | Mac-side Bonjour merge into ingest (`make discover`) |
| DHCP leases | Hostnames from `dhcpd.leases` and/or UniFi/OPNsense APIs |
| Router client list | UniFi/OPNsense inventory merge when configured |
| SNMP sysDescr | Soft OS/device hint via public community GET (read-only) |
| SMB/445 | TCP presence hint only (no dialect negotiation) |
| HTTP `Server` header | Soft OS / stack hints |

No credential attacks, banners beyond `Server`, or exploit payloads.

Type/model guessing also uses mDNS service types (`_googlecast._tcp`, `_airplay._tcp`, `_hap._tcp`, printers, etc.) and notes like `model_hint`.

Probe enable/disable is configurable in **Dashboard → Settings → Enrichment probes** (see [settings-and-sqlite.md](settings-and-sqlite.md)).

Persistent identity uses `stable_id` plus `device_mac_history`. When a new MAC appears on the same /24 with matching hostname/vendor/router client id, discovery soft-links it to the existing device (see [commercial-features.md](commercial-features.md)).

## Fields

- `vendor`, `brand`, `model`
- `device_type` — router, laptop, phone, printer, media, nas, iot, server, …
- `os_guess`
- `protocols` — dns, netbios, http, upnp, mdns
- `first_seen` / `last_seen`
- `enrichment` — JSON probe notes

## API

- `POST /api/v1/scans/enrich` — re-run enrichment on online devices
- `GET /api/v1/devices/{id}/detail` — full Fing-style detail + exposures + events

## Local usage

```bash
make local      # discover + enrich
make discover   # re-scan LAN + enrich
```

Dashboard: **Enrich details** button, or open **Details** on a device row.
