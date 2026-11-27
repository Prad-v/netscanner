# Mac menu bar companion

Lightweight SwiftUI `MenuBarExtra` app that talks to your local NetScanner agent — it does **not** scan the LAN itself.

## Location

[`mobile/macos-menubar/`](../mobile/macos-menubar/)

## Features

- Live chip: online / unknown counts from `/api/v1/overview`
- Open dashboard in browser
- Trust / Block shortcuts for the newest unknown device (`/disposition`)
- Stores agent URL + JWT/API token in Keychain

## Build

```bash
make menubar
# or
open mobile/macos-menubar/NetScannerMenuBar.xcodeproj
```

Requires macOS 13+ and a configured agent (`make local`).
