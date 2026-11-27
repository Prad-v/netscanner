# Native iOS companion (SwiftUI)

Viewer + approver for the home NetScanner agent. Credentials live in the Keychain; Local Network permission is required for LAN HTTP.

## Deploy to a connected iPhone

```bash
# From repo root — builds, installs, launches on the phone
make device
```

Requires the iPhone unlocked + Trusted, Xcode signing set up, and the same Wi‑Fi as the Mac. Agent URL + API token are baked in automatically.

## Open in Xcode

```bash
make ios
```

## Regenerate project

```bash
brew install xcodegen   # once
cd mobile/ios && xcodegen generate
```

## Screens

- Login with **Test connection** (verifies `/health` + authenticated `/health-auth`)
- Home — stats, scans, Wi‑Fi checklist, findings, exposures, events
- Devices — filters + Fing-like detail (tools, firewall, presence)
- Scans — history + Discover / Enrich / Exposure
- Settings — full agent settings form

Full guide: [docs/ios-companion.md](../../docs/ios-companion.md).

Do not embed LAN port scanners in the App Store binary — use the home agent.
