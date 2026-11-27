# Security & policy

NetScanner is designed for **home-network defense**, not offense.

## Allowed behaviors

- Discover devices on networks you own
- Inventory exposed TCP services (connect open/closed)
- Track changes and raise hardening findings
- Propose/apply blocks on **your** firewall via documented APIs
- Read live Wi‑Fi association status on the agent host and AP/client metadata from **your** controller

## Explicitly out of scope

- Exploit code, PoCs, payloads, or credential attacks
- Scanning public internet ranges or networks you do not administer
- Bypassing authentication on discovered services
- Monitor-mode RF capture, deauth, evil twin, WPS/WPA cracking, or neighbor-network probing

Wireless details: [wifi-and-wireless.md](wifi-and-wireless.md).

## Hardening the agent

- Change `NETSCANNER_API_TOKEN` from the default
- Prefer JWT for mobile: exchange the API token once, then use Bearer access tokens ([jwt-auth.md](jwt-auth.md))
- Optionally set `NETSCANNER_JWT_SECRET` so JWT signing is independent of the API token
- Keep the API on LAN / Tailscale only; do not expose it to the WAN
- Prefer mTLS or VPN for remote phone access
- Review firewall action audit log before and after changes
- Keep `NETSCANNER_OWN_NETWORK_CONFIRMED=false` until you intentionally enable scans

## Privacy

See [privacy.md](privacy.md) for the data map and what can leave the LAN.

## Privacy (summary)

Device history is stored locally in SQLite under `NETSCANNER_DATA_DIR`.
Retention defaults to `NETSCANNER_HISTORY_DAYS=90`.
