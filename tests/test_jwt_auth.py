import pytest


@pytest.mark.asyncio
async def test_auth_health_public(client):
    res = await client.get("/api/v1/auth/health")
    assert res.status_code == 200
    body = res.json()
    assert body["jwt_enabled"] is True
    assert body["issuer"] == "netscanner"


@pytest.mark.asyncio
async def test_issue_token_requires_api_token(client):
    res = await client.post("/api/v1/auth/token", json={"client_id": "test"})
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_issue_and_use_jwt(client, auth_headers):
    issued = await client.post(
        "/api/v1/auth/token",
        headers=auth_headers,
        json={"client_id": "mobile", "device_name": "Pixel", "subject": "companion"},
    )
    assert issued.status_code == 200
    pair = issued.json()
    assert pair["token_type"] == "bearer"
    assert pair["expires_in"] >= 60
    assert pair["access_token"]
    assert pair["refresh_token"]

    jwt_headers = {"Authorization": f"Bearer {pair['access_token']}"}
    overview = await client.get("/api/v1/overview", headers=jwt_headers)
    assert overview.status_code == 200
    assert "device_count" in overview.json()


@pytest.mark.asyncio
async def test_refresh_rotates_tokens(client, auth_headers):
    issued = await client.post(
        "/api/v1/auth/token",
        headers=auth_headers,
        json={"client_id": "ios"},
    )
    pair = issued.json()

    refreshed = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": pair["refresh_token"]},
    )
    assert refreshed.status_code == 200
    next_pair = refreshed.json()
    assert next_pair["access_token"] != pair["access_token"]
    assert next_pair["refresh_token"] != pair["refresh_token"]

    # New access works
    ok = await client.get(
        "/api/v1/overview",
        headers={"Authorization": f"Bearer {next_pair['access_token']}"},
    )
    assert ok.status_code == 200


@pytest.mark.asyncio
async def test_refresh_token_rejected_as_bearer(client, auth_headers):
    issued = await client.post(
        "/api/v1/auth/token",
        headers=auth_headers,
        json={},
    )
    pair = issued.json()
    # Refresh JWT must not authorize API routes
    bad = await client.get(
        "/api/v1/overview",
        headers={"Authorization": f"Bearer {pair['refresh_token']}"},
    )
    assert bad.status_code == 401


@pytest.mark.asyncio
async def test_api_token_still_works(client, auth_headers):
    res = await client.get("/api/v1/overview", headers=auth_headers)
    assert res.status_code == 200
