# Architecture

NetScanner is a **defensive** home-network visibility stack.

## Components

| Component | Role |
|-----------|------|
| `backend/services/scanner-agent` | Discovery, exposure inventory, monitoring, API, dashboard |
| Mobile companions | View inventory + approve firewall actions against the agent API |
| Home firewall adapters | `mock`, `opnsense`, `unifi` — block/quarantine with user confirm |
| `static/` | Public user guide site |
| `helm/netscanner` | Kubernetes deployment |

## Trust model

1. User must confirm they own/administer the network (consent API + UI banner).
2. Scan scope is limited to **RFC1918** private subnets.
3. Exposure checks are **TCP connect** probes against a curated port list — no exploit payloads.
4. Firewall mutations require `confirm: true` and are audited.

## Data flow

```text
LAN neighbors / demo fallback
        │
        ▼
  Discovery upsert ──► devices + events + unknown-device findings
        │
        ▼
  Exposure inventory ──► open ports + hardening hints + findings
        │
        ▼
  Dashboard / mobile ──► propose firewall action ──► provider API
```

## Why a Mac/Pi agent?

iOS and Android sandboxes cannot perform full LAN ARP/port inventory reliably.
Phones act as companions; the always-on agent does the scanning.
