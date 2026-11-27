"""DB-backed settings + scan_runs persistence."""

import pytest


@pytest.mark.asyncio
async def test_settings_seeded_and_updatable(client, auth_headers):
    r = await client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200
    data = r.json()
    assert data["firewall_provider"] == "mock"
    assert data["force_demo"] is True
    assert data["subnet"] == "10.255.0.0/24"
    assert "firewall_api_key_set" in data

    r2 = await client.put(
        "/api/v1/settings",
        headers=auth_headers,
        json={
            "discovery_interval_sec": 120,
            "exposure_concurrency": 4,
            "log_level": "WARNING",
            "force_demo": True,
        },
    )
    assert r2.status_code == 200, r2.text
    body = r2.json()
    assert body["settings"]["discovery_interval_sec"] == 120
    assert body["settings"]["exposure_concurrency"] == 4
    assert body["settings"]["log_level"] == "WARNING"
    assert "restart_required" in body

    r3 = await client.get("/api/v1/settings", headers=auth_headers)
    assert r3.json()["discovery_interval_sec"] == 120


@pytest.mark.asyncio
async def test_settings_invalid_subnet(client, auth_headers):
    r = await client.put(
        "/api/v1/settings",
        headers=auth_headers,
        json={"subnet": "not-a-subnet"},
    )
    assert r.status_code == 400


@pytest.mark.asyncio
async def test_discovery_persists_scan_run(client, auth_headers):
    r = await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})
    assert r.status_code == 200, r.text

    scans = await client.get("/api/v1/scans?limit=10", headers=auth_headers)
    assert scans.status_code == 200
    rows = scans.json()
    assert len(rows) >= 1
    latest = rows[0]
    assert latest["scan_type"] == "discovery"
    assert latest["status"] == "success"
    assert latest["device_count"] >= 1
    assert latest["finished_at"] is not None


@pytest.mark.asyncio
async def test_settings_requires_auth(client):
    r = await client.get("/api/v1/settings")
    assert r.status_code in {401, 403}
