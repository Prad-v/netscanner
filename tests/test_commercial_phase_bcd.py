"""Phases B–D: health report, WAN, users, timeline, sync, MQTT noop."""

import pytest

from app.roster_sync import decrypt_blob, encrypt_blob


def test_roster_encrypt_roundtrip():
    payload = {"format": "netscanner-roster-v1", "devices": [{"mac": "aa:bb:cc:dd:ee:ff", "is_known": True}]}
    cipher, salt = encrypt_blob("passphrase-secret", payload)
    out = decrypt_blob("passphrase-secret", cipher, salt)
    assert out["devices"][0]["mac"] == "aa:bb:cc:dd:ee:ff"


def test_roster_bad_passphrase():
    payload = {"format": "netscanner-roster-v1", "devices": []}
    cipher, salt = encrypt_blob("good", payload)
    with pytest.raises(ValueError):
        decrypt_blob("bad", cipher, salt)


@pytest.mark.asyncio
async def test_health_report(client, auth_headers):
    r = await client.get("/api/v1/reports/health", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert "markdown" in body and "summary" in body
    assert body["json_payload"]["device_count"] >= 0


@pytest.mark.asyncio
async def test_timeline(client, auth_headers):
    await client.post("/api/v1/scans/discovery", headers=auth_headers)
    r = await client.get("/api/v1/timeline?days=7", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert isinstance(r.json(), list)


@pytest.mark.asyncio
async def test_wan_sample(client, auth_headers):
    r = await client.post("/api/v1/wan/sample", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert "wan_up" in body and "dns_ok" in body
    o = (await client.get("/api/v1/overview", headers=auth_headers)).json()
    assert "wan_up" in o


@pytest.mark.asyncio
async def test_household_users_and_jwt_login(client, auth_headers):
    r = await client.post(
        "/api/v1/users",
        headers=auth_headers,
        json={"username": "alice", "password": "password123", "role": "viewer"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["role"] == "viewer"

    # Viewer JWT cannot change settings
    tok = await client.post(
        "/api/v1/auth/token",
        json={"username": "alice", "password": "password123"},
    )
    assert tok.status_code == 200, tok.text
    access = tok.json()["access_token"]
    assert tok.json()["role"] == "viewer"
    denied = await client.put(
        "/api/v1/settings",
        headers={"Authorization": f"Bearer {access}"},
        json={"log_level": "WARNING"},
    )
    assert denied.status_code == 403

    # Admin via API token still works
    ok = await client.put(
        "/api/v1/settings",
        headers=auth_headers,
        json={"log_level": "WARNING"},
    )
    assert ok.status_code == 200


@pytest.mark.asyncio
async def test_roster_sync_export_import(client, auth_headers):
    await client.put(
        "/api/v1/settings",
        headers=auth_headers,
        json={"sync_passphrase": "unit-test-passphrase"},
    )
    await client.post("/api/v1/scans/discovery", headers=auth_headers)
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    assert devices
    did = devices[0]["id"]
    await client.patch(
        f"/api/v1/devices/{did}",
        headers=auth_headers,
        json={"display_name": "Synced Name", "is_known": True, "is_trusted": True},
    )
    exp = await client.get("/api/v1/sync/export", headers=auth_headers)
    assert exp.status_code == 200, exp.text
    blob = exp.json()
    # Clear label then restore
    await client.patch(
        f"/api/v1/devices/{did}",
        headers=auth_headers,
        json={"display_name": "temp", "is_trusted": False},
    )
    imp = await client.post(
        "/api/v1/sync/import",
        headers=auth_headers,
        json={"ciphertext": blob["ciphertext"], "salt": blob["salt"]},
    )
    assert imp.status_code == 200, imp.text
    again = (await client.get(f"/api/v1/devices/{did}", headers=auth_headers)).json()
    assert again["display_name"] == "Synced Name"
    assert again["is_trusted"] is True
