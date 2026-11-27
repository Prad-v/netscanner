# IDS-lite (defensive intrusion signals)

Home-LAN anomaly detection without exploit tooling or Suricata. Signals become **findings** and optional webhook/ntfy alerts.

## What it detects

| Signal | Trigger | Severity |
|--------|---------|----------|
| **Port drift** | Trusted device opens a port outside its baseline (or reopens a closed port) | high+ |
| **Roster anomaly** | `anomaly_score` from unknown status, identity confidence, port drift, high/critical exposures | 0–100 score |
| **ARP conflict** | Neighbor table lists multiple MACs for one IP, or inventory MAC ≠ neighbor MAC | critical / high |
| **Rogue DHCP hint** | Non-router host appears to accept TCP/67 | high |
| **DNS anomaly** | Latest WAN DNS check failed | high |

## Baselines

- Trusting a device (`POST .../disposition` with `trust`) snapshots current open ports.
- Exposure scans also capture a baseline the first time a trusted device has none.
- Manual: `POST /api/v1/ids/baseline` (admin) for all trusted devices missing a baseline.

## API

- `GET /api/v1/ids/status` — run ARP/DHCP/DNS checks, rescore anomalies, return signals.
- `POST /api/v1/ids/baseline` — capture missing trusted baselines.
- Overview fields: `high_anomaly_count`, `ids_open_findings`.
- Device fields: `anomaly_score`, `baseline_ports_json`, `baseline_captured_at`.

## When it runs

- **Exposure scan** — port-drift findings + notify for trusted devices.
- **Monitor pass** (scheduler) — full `run_ids_checks` + notify for high/critical signals.
- **Web dashboard** — **IDS check** / **Capture baselines**, anomaly/IDS stats, IDS signals panel, device anomaly column + baseline in detail.
- **iOS companion** — same actions on Home; anomaly filter on Devices; anomaly/baseline on detail; Health shows IDS counters.
- **Expo / Android** — Home + dedicated **Ids** tab; device anomaly filter and baseline text.

## Client parity checklist

| Surface | Web | iOS | Expo |
|---------|-----|-----|------|
| Overview anomaly / IDS counts | ✓ | ✓ | ✓ |
| IDS check + baselines | ✓ | ✓ | ✓ |
| IDS signals list | ✓ | ✓ | ✓ |
| Device anomaly score | ✓ | ✓ | ✓ |
| Port baseline display | ✓ | ✓ | ✓ |
| Anomaly ≥40 filter | ✓ | ✓ | ✓ |

## Safety

Only RFC1918 inventory and passive/neighbor checks. No packet injection, credential spraying, or exploit payloads. Firewall actions remain confirm-gated.
