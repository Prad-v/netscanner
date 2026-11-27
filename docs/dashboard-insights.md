# Dashboard quick insights

The agent web UI home (**Dashboard** tab) leads with a quick-insights band so you can see network status before diving into the full device table.

## Panels

| Panel | Source | Purpose |
|-------|--------|---------|
| Network pulse | `/api/v1/overview` (`pulse_*`) | Healthy / attention / risk with a one-line summary |
| Needs attention | `attention_items` on overview | Clickable rows for unknowns, findings, IDS, high-risk ports, WAN |
| Recent activity | `/api/v1/timeline?days=1&limit=8` | Last 24h events, findings, scans |
| Network snapshot | overview (+ live Wi‑Fi fields) | SSID, security, subnet, last scan, cadence, WAN/DNS |

Metric chips below the header still filter the device inventory. Devices, Wi‑Fi checklist, findings, IDS signals, exposures, and events remain on the same page under the insights band.

## Pulse levels

Derived in `app/insights.py` from overview counters:

- **healthy** — scanning enabled, no unknowns / open findings / high-risk ports / IDS / WAN issues
- **attention** — unknowns, open findings, anomaly ≥40, DNS fail, or consent missing
- **risk** — high-risk exposures, IDS findings, or WAN down

## API

`GET /api/v1/overview` includes:

```json
{
  "pulse_level": "attention",
  "pulse_label": "Attention",
  "pulse_summary": "2 unknown devices · 1 open finding",
  "attention_count": 3,
  "attention_items": [
    {
      "severity": "medium",
      "title": "2 unknown devices",
      "detail": "Trust, guest, or block from the device drawer.",
      "action": "unknown"
    }
  ]
}
```

Companions can reuse these fields without scraping the HTML dashboard.

## Files

- UI: `backend/services/scanner-agent/app/static/{index.html,app.js,styles.css}`
- Logic: `backend/services/scanner-agent/app/insights.py`
- Tests: `tests/test_dashboard_insights.py`
