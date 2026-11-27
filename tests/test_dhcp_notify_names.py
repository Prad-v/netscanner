from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from app.config import Settings
from app.dhcp import parse_dhcpd_leases
from app.notify import notify_event


SAMPLE_LEASES = """
# dhcpd.leases
lease 192.168.1.50 {
  starts 4 2026/01/01 00:00:00;
  ends 4 2026/01/01 12:00:00;
  binding state active;
  hardware ethernet aa:bb:cc:dd:ee:50;
  client-hostname "living-room-tv";
}
lease 192.168.1.51 {
  binding state free;
  hardware ethernet aa:bb:cc:dd:ee:51;
  client-hostname "gone";
}
"""


def test_parse_dhcpd_leases_active_only():
    parsed = parse_dhcpd_leases(SAMPLE_LEASES)
    assert "192.168.1.50" in parsed
    assert parsed["192.168.1.50"]["hostname"] == "living-room-tv"
    assert parsed["192.168.1.50"]["mac"] == "aa:bb:cc:dd:ee:50"
    assert "192.168.1.51" not in parsed


@pytest.mark.asyncio
async def test_notify_skips_without_webhook():
    settings = Settings(notify_webhook_url="")
    await notify_event(settings, event_type="device_joined", message="x")


@pytest.mark.asyncio
async def test_notify_posts_webhook():
    settings = Settings(notify_webhook_url="http://example.test/hook")
    with patch("app.notify.httpx.AsyncClient") as client_cls:
        instance = AsyncMock()
        instance.__aenter__.return_value = instance
        instance.__aexit__.return_value = None
        instance.post = AsyncMock(return_value=AsyncMock(status_code=200, text="ok"))
        client_cls.return_value = instance
        await notify_event(
            settings,
            event_type="device_joined",
            message="New device",
            severity="high",
            device={"ip": "192.168.1.9"},
        )
        instance.post.assert_awaited()


@pytest.mark.asyncio
async def test_display_name_survives_replace_ingest(client, auth_headers):
    first = {
        "subnet": "192.168.60.0/24",
        "replace": True,
        "hosts": [
            {"ip": "192.168.60.10", "mac": "aa:bb:cc:60:00:10", "hostname": "phone.lan"},
        ],
    }
    res = await client.post("/api/v1/ingest/hosts", headers=auth_headers, json=first)
    assert res.status_code == 200
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    assert len(devices) == 1
    device_id = devices[0]["id"]

    patched = await client.patch(
        f"/api/v1/devices/{device_id}",
        headers=auth_headers,
        json={"display_name": "Kid iPad", "is_trusted": True, "is_known": True},
    )
    assert patched.status_code == 200
    assert patched.json()["display_name"] == "Kid iPad"

    second = {
        "subnet": "192.168.60.0/24",
        "replace": True,
        "hosts": [
            {"ip": "192.168.60.10", "mac": "aa:bb:cc:60:00:10", "hostname": "phone.lan"},
            {"ip": "192.168.60.11", "mac": "aa:bb:cc:60:00:11", "hostname": "new.lan"},
        ],
    }
    res = await client.post("/api/v1/ingest/hosts", headers=auth_headers, json=second)
    assert res.status_code == 200
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    by_mac = {d["mac"]: d for d in devices}
    assert by_mac["aa:bb:cc:60:00:10"]["display_name"] == "Kid iPad"
    assert by_mac["aa:bb:cc:60:00:10"]["is_trusted"] is True
    assert "aa:bb:cc:60:00:11" in by_mac


@pytest.mark.asyncio
async def test_firewall_pause_mac_mock(client, auth_headers):
    await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    device = devices[0]
    res = await client.post(
        "/api/v1/firewall/actions",
        headers=auth_headers,
        json={
            "action": "pause_mac",
            "device_id": device["id"],
            "target": device["mac"],
            "confirm": True,
            "reason": "test pause",
        },
    )
    assert res.status_code == 200
    assert res.json()["status"] == "applied"


@pytest.mark.asyncio
async def test_dhcp_file_merge_via_tmp(tmp_path: Path, monkeypatch):
    lease_file = tmp_path / "dhcpd.leases"
    lease_file.write_text(SAMPLE_LEASES, encoding="utf-8")
    from app import dhcp

    merged = dhcp.load_local_dhcp_leases([lease_file])
    assert merged["192.168.1.50"]["hostname"] == "living-room-tv"
