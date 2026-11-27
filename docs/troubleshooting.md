# Troubleshooting

## Dashboard shows 401

Enter the same value as `NETSCANNER_API_TOKEN` from `.env`.

## No real devices appear

- Confirm consent and subnet scope
- On Docker Desktop (macOS), ARP/neigh tables often do not reflect the home LAN — run the agent on a Pi on the LAN (`make deploy-pi`), or expect demo hosts
- Ensure the subnet matches your Wi‑Fi DHCP range
- Pi deploy guide: [raspberry-pi.md](raspberry-pi.md)

## Exposure scan finds nothing

Demo hosts may not have listening ports. Against real devices, only curated ports are probed; closed ports are expected and healthy.

## Firewall action returns 502

Check `NETSCANNER_FIREWALL_PROVIDER`, URL, and API key. Use `mock` for local testing.

## Tests fail locally on host

Do not run pytest on the host — use:

```bash
docker compose --profile test run --rm test
```
