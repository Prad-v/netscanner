# SQLite settings & scan history

NetScanner stores inventory **and** runtime configuration in SQLite:

`{NETSCANNER_DATA_DIR}/netscanner.db` (default `/data/netscanner.db`).

## Tables

| Table | Purpose |
|-------|---------|
| `devices`, `exposures`, `findings`, `device_events`, … | Inventory (existing) |
| `app_settings` | Singleton runtime config (seeded from env on first boot) |
| `scan_runs` | History of discovery / exposure / ingest runs |
| `scan_state` | Last successful LAN scan summary |

## Env → DB

On first start, values from `.env` / Compose seed `app_settings`. After that, the **Settings** page (and `PUT /api/v1/settings`) is the source of truth for:

- `host`, `port`, `data_dir`
- `subnet` (one or more RFC1918 CIDRs, comma-separated), `own_network_confirmed`
- discovery / exposure / monitor intervals (`discovery_interval_sec` default **1800** = 30 minutes)
- exposure timeout & concurrency
- firewall provider / URL / API key / TLS verify
- `history_days`, `log_level`
- `force_demo`, `skip_sweep`
- enrichment probes: `probe_dns`, `probe_netbios`, `probe_http`, `probe_ssdp`, `probe_mdns`, `probe_snmp`, `probe_smb`

`NETSCANNER_API_TOKEN` stays in env (auth secret, not moved to DB).

### Enrichment probes

Toggle which fingerprints run during enrich / discovery (Dashboard → Settings → Probes). OUI vendor lookup always runs.

| Setting | Probe |
|---------|--------|
| `probe_dns` | Reverse DNS hostname |
| `probe_netbios` | NetBIOS name (UDP/137) |
| `probe_http` | HTTP(S) `Server` header |
| `probe_ssdp` | SSDP / UPnP |
| `probe_mdns` | mDNS / Bonjour (in-agent) |
| `probe_snmp` | SNMP sysDescr (public, read-only) |
| `probe_smb` | TCP/445 presence hint |

Host-side Bonjour (`dns-sd` in `make discover`) is separate from `probe_mdns`.

### Discovery interval

| Place | Effect |
|-------|--------|
| Settings UI / `PUT /api/v1/settings` | Source of truth while agent is running |
| `NETSCANNER_DISCOVERY_INTERVAL_SEC` | Seeds DB on first boot; `make local` / `scripts/sync-discovery-interval.sh` can re-push |
| `make watch-discover` | Sleeps using live Settings value each cycle |

Examples: `900` = 15m, `1800` = 30m, `3600` = 60m.

Changing `host`, `port`, `data_dir`, or `log_level` is saved immediately but may need an agent **restart** to fully apply (bind address / DB path / logging bootstrap).

## API

```http
GET  /api/v1/settings
PUT  /api/v1/settings
GET  /api/v1/scans?limit=50
```

Firewall API keys are write-only in the UI: leave blank to keep the stored value.

## UI

Dashboard tabs:

1. **Dashboard** — devices / findings / exposures  
2. **Scan history** — rows from `scan_runs`  
3. **Settings** — edit DB-backed config  

### Settings sub-tabs

The Settings page is split into section tabs (Save changes stays available on config tabs and writes the whole form):

| Tab | Contents |
|-----|----------|
| **Network** | Host, port, data dir, subnets, ownership confirmation |
| **Cadence** | Discovery / exposure / monitor intervals and presets |
| **Firewall** | Provider, URL, API key, TLS verify |
| **Retention** | History days and log level |
| **Probes** | Enrichment probe toggles |
| **Alerts** | Webhooks, quiet hours, MQTT, WAN checks, sync |
| **Demo** | Force demo hosts / skip ping sweep |
| **Users** | Household JWT users and roster import/export |

## Local / Pi

Compose still mounts `scanner-data:/data` so the SQLite file survives container recreation. Redeploy with `make deploy-pi` or `make local` after pulling these changes.
