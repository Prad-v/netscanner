import pytest

from app.wifi_security import build_wifi_checklist
from app.config import Settings
from app.router_inventory import merge_host_lists
from app.discovery import DiscoveredHost


def test_wifi_checklist_flags_open():
    settings = Settings(wifi_ssid="HomeLAN", wifi_security="open")
    checks = {c.id: c for c in build_wifi_checklist(settings)}
    assert checks["encryption"].status == "fail"


def test_wifi_checklist_ok_wpa3():
    settings = Settings(wifi_ssid="HomeLAN", wifi_security="wpa3")
    checks = {c.id: c for c in build_wifi_checklist(settings)}
    assert checks["encryption"].status == "ok"


def test_merge_host_lists_prefers_real_mac():
    a = [
        DiscoveredHost(ip="192.168.1.10", mac="02:00:00:00:0a:01", hostname=None, source="arp"),
    ]
    b = [
        DiscoveredHost(
            ip="192.168.1.10",
            mac="aa:bb:cc:dd:ee:10",
            hostname="phone.lan",
            protocols="dhcp,router",
            source="unifi",
        ),
    ]
    merged = merge_host_lists(a, b)
    assert len(merged) == 1
    assert merged[0].mac == "aa:bb:cc:dd:ee:10"
    assert merged[0].hostname == "phone.lan"


@pytest.mark.asyncio
async def test_presence_and_last_scan(client, auth_headers):
    await client.post(
        "/api/v1/ingest/hosts",
        headers=auth_headers,
        json={
            "subnet": "192.168.70.0/24",
            "replace": True,
            "hosts": [
                {"ip": "192.168.70.5", "mac": "aa:bb:cc:70:00:05", "hostname": "desk"},
            ],
        },
    )
    overview = (await client.get("/api/v1/overview", headers=auth_headers)).json()
    assert overview["last_scan_at"]
    assert overview["last_scan_source"] == "host-discover"
    assert overview["last_scan_count"] >= 1

    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    device_id = devices[0]["id"]
    presence = (await client.get(f"/api/v1/devices/{device_id}/presence", headers=auth_headers)).json()
    assert len(presence) >= 1
    assert presence[0]["online"] is True

    detail = (await client.get(f"/api/v1/devices/{device_id}/detail", headers=auth_headers)).json()
    assert "presence" in detail
    assert len(detail["presence"]) >= 1


@pytest.mark.asyncio
async def test_wifi_checklist_api(client, auth_headers):
    res = await client.get("/api/v1/wifi/checklist", headers=auth_headers)
    assert res.status_code == 200
    body = res.json()
    assert "checks" in body
    assert any(c["id"] == "encryption" for c in body["checks"])


@pytest.mark.asyncio
async def test_owner_patch(client, auth_headers):
    await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    device_id = devices[0]["id"]
    res = await client.patch(
        f"/api/v1/devices/{device_id}",
        headers=auth_headers,
        json={"owner": "Alex", "display_name": "Alex Phone"},
    )
    assert res.status_code == 200
    assert res.json()["owner"] == "Alex"
    assert res.json()["display_name"] == "Alex Phone"


@pytest.mark.asyncio
async def test_soft_replace_keeps_same_subnet_offline(client, auth_headers):
    await client.post(
        "/api/v1/ingest/hosts",
        headers=auth_headers,
        json={
            "subnet": "192.168.71.0/24",
            "replace": True,
            "hosts": [
                {"ip": "192.168.71.1", "mac": "aa:bb:cc:71:00:01", "hostname": "gw"},
                {"ip": "192.168.71.2", "mac": "aa:bb:cc:71:00:02", "hostname": "phone"},
            ],
        },
    )
    await client.post(
        "/api/v1/ingest/hosts",
        headers=auth_headers,
        json={
            "subnet": "192.168.71.0/24",
            "replace": True,
            "hosts": [
                {"ip": "192.168.71.1", "mac": "aa:bb:cc:71:00:01", "hostname": "gw"},
            ],
        },
    )
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    by_mac = {d["mac"]: d for d in devices}
    assert "aa:bb:cc:71:00:02" in by_mac
    assert by_mac["aa:bb:cc:71:00:02"]["online"] is False
