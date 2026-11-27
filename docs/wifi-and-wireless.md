# Wi‑Fi detection & wireless visibility

Defensive wireless features for networks you own. NetScanner reads **connected-interface** metadata and **your** router/controller APIs. It does **not** use monitor mode, packet injection, deauth, handshake capture, or offensive RF tooling.

## Capabilities

| Capability | How |
|------------|-----|
| Live Wi‑Fi status | Host OS (`airport` / `networksetup` on macOS; `nmcli` / `iw` on Linux) |
| Encryption checklist | Live security + `NETSCANNER_WIFI_SECURITY` fallback |
| Per-device link / SSID / AP / signal | UniFi (or DHCP hints) merged into device enrichment |
| Access-point inventory | UniFi controller device list (`type=uap` / radio table) |
| Signal / roam history | Samples stored on discovery/monitor; prune with presence retention |
| Unknown wireless alerts | Findings + webhook when an unknown wireless client is online |
| Guest SSID awareness | Tag clients on configured guest SSIDs in the checklist |
| Unexpected association | Alert if the agent joins an SSID outside the expected list |

## API

- `GET /api/v1/wifi/status` — live association (SSID, BSSID, security, channel, band, signal)
- `GET /api/v1/wifi/checklist` — hardening checklist fed by live status + wireless stats
- `GET /api/v1/wifi/access-points?refresh=false` — own AP inventory (UniFi)
- `GET /api/v1/devices` / `detail` — includes `link_type`, `wifi_ssid`, `wifi_ap`, `wifi_signal`, `wifi_channel`, `wifi_band`
- `GET /api/v1/devices/{id}/signal?hours=48` — signal timeline

## Environment

```bash
# Hints when host detection is unavailable (e.g. Docker without host networking)
NETSCANNER_WIFI_SSID=MyHome
NETSCANNER_WIFI_SECURITY=wpa3

# Comma-separated guest / IoT SSIDs
NETSCANNER_WIFI_GUEST_SSIDS=Guest,IoT

# SSIDs the agent is allowed to join (unexpected association finding)
NETSCANNER_WIFI_EXPECTED_SSIDS=MyHome

# Findings for unknown wireless clients (default true)
NETSCANNER_WIFI_ALERT_UNKNOWN_CLIENTS=true
```

`make local` / `scripts/prepare-local-env.sh` best-effort fills `NETSCANNER_WIFI_SSID` on macOS.

For richest wireless metadata, set UniFi as the firewall provider:

```bash
NETSCANNER_FIREWALL_PROVIDER=unifi
NETSCANNER_FIREWALL_URL=https://192.168.1.1
NETSCANNER_FIREWALL_API_KEY=...
NETSCANNER_ROUTER_INVENTORY=true
```

On Raspberry Pi, prefer host networking (`make host-pi` / `docker-compose.host.yml`) so live Wi‑Fi status can see the radio.

## Out of scope

- Scanning neighboring networks you do not administer
- WPS PIN attacks, evil twin / rogue AP tooling, deauthentication
- Raw 802.11 capture or cracker integration

See [security.md](security.md).
