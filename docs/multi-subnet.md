# Multiple subnet scanning

NetScanner can inventory several RFC1918 ranges in one agent.

## Configuration

Set a comma-separated list in any of:

- Dashboard **Settings → Network → Subnets**
- Consent banner subnet field
- Env bootstrap: `NETSCANNER_SUBNET=192.168.1.0/24, 192.168.86.0/24`

Separators: comma, space, semicolon, or newlines. Values are validated, de-duplicated, and stored canonically as `a.b.c.0/24, x.y.z.0/24`.

## Behavior

| Area | Behavior |
|------|----------|
| Discovery | Sweeps / ARP-filters **each** CIDR, then merges by IP |
| Exposure | Online devices in **any** configured CIDR are inventoried |
| Replace / prune | Devices outside **all** configured CIDRs can be pruned on host-ingest replace |
| Overview | `subnet` (joined string) + `subnets` (array) |

Only IPv4 private (RFC1918) networks are accepted.

## API

```http
PUT /api/v1/settings
{"subnet": "192.168.1.0/24, 10.0.0.0/24"}
```

```http
GET /api/v1/overview
→ "subnet": "192.168.1.0/24, 10.0.0.0/24"
→ "subnets": ["192.168.1.0/24", "10.0.0.0/24"]
```
