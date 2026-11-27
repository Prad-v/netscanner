# NetScanner

Defensive **home Wi‑Fi visibility** agent (Fing-like): discover devices, enrich vendor/type/OS, inventory exposed services, track findings, and confirm firewall blocks on networks you own.

> Own-network only. RFC1918 scope. TCP connect inventory. No exploit tooling.

## Quick start (Make)

```bash
cp .env.example .env   # set NETSCANNER_API_TOKEN
make local             # run on this laptop
make device            # build + install native iOS app on iPhone
make ios               # open SwiftUI project in Xcode
make test              # Dockerized tests
make stop              # stop laptop services
```

| Target | What it does |
|--------|----------------|
| `make local` | Auto-detect Wi‑Fi, start agent, live ARP/ping discovery |
| `make discover` | Re-run live host discovery into the running agent |
| `make device` | Build + install native SwiftUI companion on a connected iPhone |
| `make ios` | Starts LAN agent + opens Xcode for manual Run |
| `make expo` | Expo Go QR companion (fallback) |
| `make open-local` | Opens http://localhost:18080 |
| `make doctor` | Checks Docker / Node / Xcode / LAN IP |
| `make deploy-pi` | Build arm64 image + deploy to Raspberry Pi over SSH |
| `make host-pi` | On the Pi itself: host-network agent |

| URL | Purpose |
|-----|---------|
| http://localhost:18080 | Agent dashboard + API |
| http://localhost:8088 | Static user guide |

## Tests (required in CI)

```bash
docker compose --profile test run --rm test
```

## Layout

```text
backend/services/scanner-agent/   # FastAPI agent (discovery, exposure, monitor, firewall)
tests/                            # Single test folder (Dockerized)
docs/                             # Architecture, API, usage, security
static/                           # User guide site
mobile/                           # iOS/Android companion guidance + TS client
helm/netscanner/                  # Production Kubernetes chart
```

## Documentation

- [Architecture](docs/architecture.md)
- [Wi‑Fi & wireless](docs/wifi-and-wireless.md)
- [API](docs/api.md)
- [Usage](docs/usage.md)
- [Dashboard quick insights](docs/dashboard-insights.md)
- [iOS companion](docs/ios-companion.md)
- [Security](docs/security.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Raspberry Pi](docs/raspberry-pi.md)
- [SQLite settings & scans](docs/settings-and-sqlite.md)
- [Multiple subnets](docs/multi-subnet.md)
- [User guide site](static/index.html)

## Helm

```bash
helm upgrade --install netscanner ./helm/netscanner -f helm/netscanner/values-dev.yaml
```

On successful commits to `main`, CI bumps the Helm chart patch version and image tag.

## Mobile

See [mobile/README.md](mobile/README.md) and [docs/ios-companion.md](docs/ios-companion.md). Companions consume the agent API; they do not run raw LAN scanners.

```bash
make device    # install native app on iPhone
make ios       # open Xcode
make expo      # Expo Go fallback
```
