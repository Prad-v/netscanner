# Native iOS companion (SwiftUI)

The **NetScanner** iPhone app is a viewer + approver for the home agent API. It does **not** ARP-scan or port-probe the LAN — the always-on agent does that.

## Requirements

- macOS with Xcode 15+ (iOS 17 deployment target)
- Apple Development signing identity (Automatic Signing)
- iPhone unlocked, Trusted, Developer Mode on
- Optional: [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`) to regenerate from `project.yml`
- Agent reachable on the same Wi‑Fi (or Tailscale / reverse proxy with HTTPS)

## Deploy to iPhone (`make device`)

```bash
make device
```

This will:

1. Start the laptop agent (LAN-reachable) and docs site
2. Detect your Apple Development Team ID (override with `NETSCANNER_DEVELOPMENT_TEAM`)
3. Bake agent URL + `NETSCANNER_API_TOKEN` into `GeneratedAgentConfig.swift`
4. Build, install, and launch **NetScanner** on the connected iPhone

| Env override | Purpose |
|--------------|---------|
| `IOS_DEVICE_UDID` | Force a specific hardware UDID |
| `NETSCANNER_DEVELOPMENT_TEAM` | Force signing Team ID |

On first launch the app is **locked** until Face ID / passcode, Sign in with Apple, or Google succeeds (see [mobile-app-lock.md](mobile-app-lock.md)). Allow **Local Network** and **Face ID** when prompted. After unlock, the app exchanges the API token for a JWT session in the Keychain (see [jwt-auth.md](jwt-auth.md)).

Optional Google unlock:

```bash
export NETSCANNER_GOOGLE_IOS_CLIENT_ID="your-ios-oauth-client.apps.googleusercontent.com"
make device
```

### First-time provisioning tip

If `make device` fails on signing, run `make ios`, select your iPhone in Xcode, press **Run** once, then retry `make device`.

## Open in Xcode (`make ios`)

```bash
make ios
```

Starts the agent and opens `mobile/ios/NetScanner.xcodeproj` for manual Run / debugging.

## Expo fallback (`make expo`)

```bash
make expo
```

LAN agent + Expo Go QR (cross-platform). Prefer `make device` for the native app.

## Screens (dashboard parity)

| Tab | Capabilities |
|-----|----------------|
| Home | Live/demo chip, connectivity banner, consent, stats (incl. anomaly / IDS), Discover/Enrich/Exposure/**IDS check**/Baselines, Wi‑Fi checklist, IDS signals, findings, exposures, events |
| Devices | Search + status/type/**anomaly** filters, detail (labels, presence, risk/**anomaly**/port baseline, ping/traceroute/WoL, Trust·Guest·Block, quarantine/pause/block, open ports) |
| Health | Weekly-style health report + WAN + IDS anomaly counters |
| Timeline | Investigation feed (events / findings / firewall / scans) |
| Scans | Scan history + trigger discovery/enrich/exposure |
| Settings | SQLite-backed settings (cadence, firewall, probes, demo flags) + credential management |

Web dashboard and Expo companion expose the same IDS surfaces (`/api/v1/ids/status`, `/ids/baseline`, overview `high_anomaly_count` / `ids_open_findings`, device `anomaly_score` / baselines). See [ids.md](ids.md).

### Backend connectivity check

Login and Home/Settings expose **Test connection**, which probes:

1. `GET /health` — agent process reachable  
2. `GET /api/v1/auth/health` — JWT config  
3. `GET /api/v1/health-auth` (after JWT login) — credentials actually work  

The banner shows **Backend connected** only when both reachability and auth succeed (with latency). Pull-to-refresh re-runs the probe before syncing inventory.

Offline: last successful snapshot is cached on device.

## Project layout

```text
mobile/ios/
  project.yml
  NetScanner.xcodeproj/
  NetScanner/
    NetScannerApp.swift
    Models/Models.swift
    Services/{APIClient,AppState,KeychainStore,AgentConfig}.swift
    Generated/GeneratedAgentConfig.swift   # filled by make device
    Views/…
    Info.plist
```

```bash
cd mobile/ios && xcodegen generate
```

## Non-goals

- No raw ARP / port scanners in the App Store binary
- No exploit tooling
- No WAN exposure of the agent API — keep it on LAN / Tailscale

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| No physical iPhone detected | USB/wireless debugging; Trust; Developer Mode; unlock phone |
| Code sign / provisioning error | `make ios` → Run once; confirm Xcode → Settings → Accounts |
| Connection refused / timeout | Same Wi‑Fi; `make status` LAN URL |
| 401 | Clear credentials in-app; re-run `make device` |
| Empty device list | `make discover` or Dashboard → Scan |

See also [usage.md](usage.md), [api.md](api.md), [jwt-auth.md](jwt-auth.md), and [mobile/README.md](../mobile/README.md).
