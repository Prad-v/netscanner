"""Backend connectivity contract used by mobile companions (health + auth)."""

import pytest


@pytest.mark.asyncio
async def test_public_health_for_mobile_probe(client):
    res = await client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert "version" in body or "service" in body


@pytest.mark.asyncio
async def test_auth_health_for_mobile_probe(client):
    res = await client.get("/api/v1/auth/health")
    assert res.status_code == 200
    body = res.json()
    assert "jwt_enabled" in body


@pytest.mark.asyncio
async def test_health_auth_requires_credentials(client):
    res = await client.get("/api/v1/health-auth")
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_health_auth_with_api_token(client, auth_headers):
    res = await client.get("/api/v1/health-auth", headers=auth_headers)
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_mobile_connectivity_sequence(client, auth_headers):
    """Mirrors NetScannerClient.testConnectivity / iOS APIClient.testConnectivity."""
    health = await client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    auth_health = await client.get("/api/v1/auth/health")
    assert auth_health.status_code == 200

    issued = await client.post(
        "/api/v1/auth/token",
        headers=auth_headers,
        json={"client_id": "mobile-connectivity", "subject": "companion"},
    )
    assert issued.status_code == 200
    access = issued.json()["access_token"]

    authed = await client.get(
        "/api/v1/health-auth",
        headers={"Authorization": f"Bearer {access}"},
    )
    assert authed.status_code == 200
    assert authed.json()["status"] == "ok"

    overview = await client.get(
        "/api/v1/overview",
        headers={"Authorization": f"Bearer {access}"},
    )
    assert overview.status_code == 200
    assert "device_count" in overview.json()
    assert "scanning_enabled" in overview.json()
