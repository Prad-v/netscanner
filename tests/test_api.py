import pytest


@pytest.mark.asyncio
async def test_health_unauthenticated(client):
    res = await client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_api_requires_token(client):
    res = await client.get("/api/v1/overview")
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_overview_and_consent(client, auth_headers):
    res = await client.get("/api/v1/overview", headers=auth_headers)
    assert res.status_code == 200
    body = res.json()
    assert "device_count" in body
    assert body["firewall_provider"] == "mock"

    res = await client.post(
        "/api/v1/consent",
        headers=auth_headers,
        json={"own_network_confirmed": True, "subnet_scope": "10.255.0.0/24"},
    )
    assert res.status_code == 200
    assert res.json()["scanning_enabled"] is True


@pytest.mark.asyncio
async def test_consent_rejects_public_subnet(client, auth_headers):
    res = await client.post(
        "/api/v1/consent",
        headers=auth_headers,
        json={"own_network_confirmed": True, "subnet_scope": "8.8.8.0/24"},
    )
    assert res.status_code == 400


@pytest.mark.asyncio
async def test_discovery_scan_creates_devices(client, auth_headers):
    res = await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})
    assert res.status_code == 200
    assert "devices" in res.json()["message"].lower() or "Discovery" in res.json()["message"]

    devices = await client.get("/api/v1/devices", headers=auth_headers)
    assert devices.status_code == 200
    assert len(devices.json()) >= 1


@pytest.mark.asyncio
async def test_firewall_propose_then_apply(client, auth_headers):
    await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    device = devices[0]

    proposed = await client.post(
        "/api/v1/firewall/actions",
        headers=auth_headers,
        json={
            "action": "block_ip",
            "device_id": device["id"],
            "target": device["ip"],
            "confirm": False,
        },
    )
    assert proposed.status_code == 200
    assert proposed.json()["status"] == "proposed"

    applied = await client.post(
        "/api/v1/firewall/actions",
        headers=auth_headers,
        json={
            "action": "block_ip",
            "device_id": device["id"],
            "target": device["ip"],
            "confirm": True,
            "reason": "test block",
        },
    )
    assert applied.status_code == 200
    assert applied.json()["status"] == "applied"


@pytest.mark.asyncio
async def test_trust_device(client, auth_headers):
    await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    device_id = devices[0]["id"]
    res = await client.patch(
        f"/api/v1/devices/{device_id}",
        headers=auth_headers,
        json={"is_known": True, "is_trusted": True},
    )
    assert res.status_code == 200
    assert res.json()["is_trusted"] is True
