# Alerts, custom names & DHCP hostnames

## Custom display names

Each device can have a `display_name` that survives re-scans (trust/known flags are also preserved on soft-replace ingest).

```http
PATCH /api/v1/devices/{id}
X-API-Token: …
{"display_name": "Kid iPad", "is_known": true}
```

Dashboard: open **Details** → set name → **Save name**. Filters: search box, online/offline/unknown/trusted, device type.

## Join / leave alerts

Discovery emits `device_joined`, `device_online`, and `device_offline` events.

1. **Dashboard banner** + optional browser Notification API (**Enable browser alerts**).
2. **Webhook** — set `NETSCANNER_NOTIFY_WEBHOOK_URL` to any HTTPS endpoint (ntfy, Slack incoming, Discord, etc.). Payload:

```json
{
  "source": "netscanner",
  "event_type": "device_joined",
  "message": "New device discovered: …",
  "severity": "high",
  "device": { "id": 1, "ip": "192.168.1.50", "mac": "…", "hostname": "…", "display_name": null }
}
```

## DHCP hostnames

Hostnames are merged from:

| Source | When |
|--------|------|
| ISC `dhcpd.leases` files | Present on agent/host (`/var/lib/dhcp/dhcpd.leases`, …) or `NETSCANNER_DHCP_LEASES` |
| OPNsense DHCPv4 leases API | `NETSCANNER_FIREWALL_PROVIDER=opnsense` + URL/key |
| UniFi active clients | `NETSCANNER_FIREWALL_PROVIDER=unifi` + URL/key |
| Host `make discover` | Parses local lease files before ingest |

Protocols list may include `dhcp` when a lease contributed the name.
