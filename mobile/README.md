# Mobile companions (iOS / Android)

Phones cannot reliably ARP-scan or raw-socket probe a LAN. Companions are **viewers + approvers** for the home agent API.

## Deploy options

| Target | Client |
|--------|--------|
| `make device` | **Build + install** native SwiftUI app on a connected iPhone |
| `make ios` | Open Xcode for manual Run / debugging |
| `make expo` | Expo Go companion (QR) on same Wi‑Fi |
| Safari | Open the printed LAN dashboard URL |

Keep the Mac/Pi agent and phone on the same Wi‑Fi (or use Tailscale).

## Native iOS (SwiftUI)

See [ios/README.md](ios/README.md) and [docs/ios-companion.md](../docs/ios-companion.md).

```bash
make device    # install on iPhone
```

Bakes agent URL + API token into the binary, installs via `xcodebuild` + `devicectl`, then exchanges for a JWT session (`/api/v1/auth/token`).

Dashboard parity tabs: **Home** (stats, scans, Wi‑Fi, findings, exposures, events), **Devices** (detail/tools/firewall), **Scans**, **Settings**. **Test connection** verifies the agent is reachable and credentials work before syncing. Offline cache of the last successful snapshot.

**App lock (enforced):** Face ID / passcode by default; Sign in with Apple; optional Google (`NETSCANNER_GOOGLE_IOS_CLIENT_ID`). See [docs/mobile-app-lock.md](../docs/mobile-app-lock.md).

## Expo companion

```bash
make expo
```

`mobile/expo/App.tsx` loads overview, devices, findings, and events via `mobile/shared/netscannerClient.ts` (JWT bootstrap). See [docs/jwt-auth.md](../docs/jwt-auth.md).

## Local Network notes

- **iOS**: enable Local Network permission when talking to a LAN agent; prefer HTTPS via reverse proxy or Tailscale Serve for production.
- **Android**: cleartext HTTP to LAN IPs requires a network security config for debug builds.

## Explicit non-goals on mobile

- No raw ARP/port scanners in the App Store / Play builds
- No exploit tooling
