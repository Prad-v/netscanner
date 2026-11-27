"""Contract tests for fields consumed by mobile companions (SwiftUI + Expo)."""

import pytest

OVERVIEW_REQUIRED = {
    "device_count",
    "online_count",
    "unknown_count",
    "open_findings",
    "high_risk_exposures",
    "scanning_enabled",
    "firewall_provider",
    "high_anomaly_count",
    "ids_open_findings",
    "pulse_level",
    "pulse_label",
    "pulse_summary",
    "attention_count",
    "attention_items",
}

DEVICE_REQUIRED = {
    "id",
    "mac",
    "ip",
    "hostname",
    "is_known",
    "is_trusted",
    "first_seen",
    "last_seen",
    "online",
    "risk_score",
    "anomaly_score",
    "baseline_ports_json",
    "baseline_captured_at",
}

FINDING_REQUIRED = {
    "id",
    "title",
    "detail",
    "severity",
    "status",
    "created_at",
    "updated_at",
}

EVENT_REQUIRED = {
    "id",
    "event_type",
    "message",
    "severity",
    "created_at",
}


@pytest.mark.asyncio
async def test_overview_contract_for_mobile(client, auth_headers):
    res = await client.get("/api/v1/overview", headers=auth_headers)
    assert res.status_code == 200
    body = res.json()
    missing = OVERVIEW_REQUIRED - set(body)
    assert not missing, f"overview missing keys for mobile clients: {missing}"


@pytest.mark.asyncio
async def test_devices_findings_events_contract(client, auth_headers):
    await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})

    devices = await client.get("/api/v1/devices", headers=auth_headers)
    assert devices.status_code == 200
    rows = devices.json()
    assert len(rows) >= 1
    missing = DEVICE_REQUIRED - set(rows[0])
    assert not missing, f"device missing keys for mobile clients: {missing}"
    # Optional companion fields used by Swift/TS clients when present
    for key in ("display_name", "owner", "vendor", "device_type", "os_guess"):
        assert key in rows[0]

    findings = await client.get("/api/v1/findings", headers=auth_headers)
    assert findings.status_code == 200
    for row in findings.json():
        missing = FINDING_REQUIRED - set(row)
        assert not missing, f"finding missing keys: {missing}"

    events = await client.get("/api/v1/events?limit=10", headers=auth_headers)
    assert events.status_code == 200
    for row in events.json():
        missing = EVENT_REQUIRED - set(row)
        assert not missing, f"event missing keys: {missing}"


@pytest.mark.asyncio
async def test_ids_contract_for_mobile(client, auth_headers):
    status = await client.get("/api/v1/ids/status", headers=auth_headers)
    assert status.status_code == 200, status.text
    body = status.json()
    for key in ("signals", "arp_neighbors", "baselines_captured", "high_anomaly_devices"):
        assert key in body
    assert isinstance(body["signals"], list)

    baseline = await client.post("/api/v1/ids/baseline", headers=auth_headers, json={})
    assert baseline.status_code == 200, baseline.text
    assert "captured" in baseline.json()
    assert "message" in baseline.json()


@pytest.mark.asyncio
async def test_companion_actions_contract(client, auth_headers):
    await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})
    device = (await client.get("/api/v1/devices", headers=auth_headers)).json()[0]
    device_id = device["id"]

    renamed = await client.patch(
        f"/api/v1/devices/{device_id}",
        headers=auth_headers,
        json={"display_name": "Companion Test Phone", "is_known": True},
    )
    assert renamed.status_code == 200
    assert renamed.json()["display_name"] == "Companion Test Phone"

    trusted = await client.patch(
        f"/api/v1/devices/{device_id}",
        headers=auth_headers,
        json={"is_trusted": True, "is_known": True},
    )
    assert trusted.status_code == 200
    assert trusted.json()["is_trusted"] is True

    blocked = await client.post(
        "/api/v1/firewall/actions",
        headers=auth_headers,
        json={
            "action": "block_ip",
            "device_id": device_id,
            "target": device["ip"],
            "reason": "Companion-approved block",
            "confirm": True,
        },
    )
    assert blocked.status_code == 200
    assert blocked.json()["status"] == "applied"

    paused = await client.post(
        "/api/v1/firewall/actions",
        headers=auth_headers,
        json={
            "action": "pause_mac",
            "device_id": device_id,
            "target": device["mac"],
            "reason": "Companion-approved pause",
            "confirm": True,
        },
    )
    assert paused.status_code == 200
    assert paused.json()["status"] == "applied"
