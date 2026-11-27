"""Wi‑Fi detection, checklist live data, AP inventory, signal samples."""

from __future__ import annotations

import json

import pytest

from app.config import Settings
from app.models import Device, WifiSignalSample
from app.wifi_detect import (
    WifiStatus,
    merge_wifi_status,
    normalize_security,
    _parse_airport_info,
    _parse_nmcli,
)
from app.wifi_security import build_wifi_checklist
from app.wireless import (
    alert_unknown_wireless_clients,
    record_signal_sample,
    wireless_fields_from_device,
)


def test_normalize_security():
    assert normalize_security("WPA3-Personal") == "wpa3"
    assert normalize_security("WPA2 PSK") == "wpa2"
    assert normalize_security("open") == "open"
    assert normalize_security("") == "unknown"


def test_parse_airport_info():
    text = """
     agrCtlRSSI: -55
     BSSID: aa:bb:cc:dd:ee:ff
     SSID: HomeLAN
     channel: 36 (5GHz, 80MHz)
     link auth: wpa3-sae
    """
    status = _parse_airport_info(text)
    assert status.ssid == "HomeLAN"
    assert status.bssid == "aa:bb:cc:dd:ee:ff"
    assert status.channel == 36
    assert status.band == "5"
    assert status.security == "wpa3"
    assert status.signal_dbm == -55.0


def test_parse_nmcli_active():
    text = (
        "yes:HomeLAN:aa\\:bb\\:cc\\:dd\\:ee\\:01:6:130 Mbit/s:70:WPA2\n"
        "no:Other:ff\\:ff\\:ff\\:ff\\:ff\\:ff:1:54:10:WPA2\n"
    )
    status = _parse_nmcli(text)
    assert status.ssid == "HomeLAN"
    assert status.bssid == "aa:bb:cc:dd:ee:01"
    assert status.channel == 6
    assert status.band == "2.4"
    assert status.security == "wpa2"
    assert status.signal_pct == 70.0


def test_merge_wifi_status_env_fallback():
    host = WifiStatus(source="none")
    merged = merge_wifi_status(host, env_ssid="EnvSSID", env_security="wpa2")
    assert merged.ssid == "EnvSSID"
    assert merged.security == "wpa2"
    assert merged.source == "env"


def test_checklist_uses_live_status_and_stats():
    settings = Settings(wifi_ssid="", wifi_security="")
    wifi = WifiStatus(ssid="LiveNet", security="wpa3", channel=44, band="5", source="host")
    checks = {
        c.id: c
        for c in build_wifi_checklist(
            settings,
            wifi=wifi,
            wireless_stats={
                "wireless_count": 3,
                "unknown_wireless_count": 1,
                "guest_wireless_count": 0,
                "ap_count": 2,
                "ap_online": 2,
            },
        )
    }
    assert checks["encryption"].status == "ok"
    assert "LiveNet" in checks["ssid"].detail
    assert checks["unknown_wireless"].status == "fail"
    assert checks["access_points"].status == "ok"


def test_wireless_fields_from_enrichment():
    device = Device(
        mac="aa:bb:cc:dd:ee:10",
        ip="192.168.1.10",
        enrichment=json.dumps(
            {"notes": {"link": "wireless", "ssid": "Home", "ap": "ap1", "signal": "-62", "channel": "36", "band": "5"}}
        ),
    )
    fields = wireless_fields_from_device(device)
    assert fields["link_type"] == "wireless"
    assert fields["wifi_ssid"] == "Home"
    assert fields["wifi_ap"] == "ap1"
    assert fields["wifi_signal"] == -62.0
    assert fields["wifi_channel"] == 36
    assert fields["wifi_band"] == "5"


@pytest.mark.asyncio
async def test_wifi_status_and_aps_api(client, auth_headers):
    status = await client.get("/api/v1/wifi/status", headers=auth_headers)
    assert status.status_code == 200
    body = status.json()
    assert "source" in body
    assert "ssid" in body

    checklist = await client.get("/api/v1/wifi/checklist", headers=auth_headers)
    assert checklist.status_code == 200
    data = checklist.json()
    assert "checks" in data
    assert any(c["id"] == "unknown_wireless" for c in data["checks"])
    assert any(c["id"] == "access_points" for c in data["checks"])

    aps = await client.get("/api/v1/wifi/access-points", headers=auth_headers)
    assert aps.status_code == 200
    assert isinstance(aps.json(), list)


@pytest.mark.asyncio
async def test_device_wireless_fields_and_signal(client, auth_headers):
    await client.post(
        "/api/v1/ingest/hosts",
        headers=auth_headers,
        json={
            "subnet": "192.168.80.0/24",
            "replace": True,
            "hosts": [
                {
                    "ip": "192.168.80.5",
                    "mac": "aa:bb:cc:80:00:05",
                    "hostname": "phone",
                    "enrichment": json.dumps(
                        {"notes": {"link": "wireless", "ssid": "Home", "ap": "uap", "signal": "-58"}}
                    ),
                }
            ],
        },
    )
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    phone = next(d for d in devices if d["mac"] == "aa:bb:cc:80:00:05")
    assert phone["link_type"] == "wireless"
    assert phone["wifi_ssid"] == "Home"
    assert phone["wifi_signal"] == -58.0

    # Seed a signal sample via DB helpers using the app session path
    from app.db import session_factory
    from sqlalchemy import select

    async with session_factory()() as session:
        row = (
            await session.execute(select(Device).where(Device.mac == "aa:bb:cc:80:00:05"))
        ).scalar_one()
        await record_signal_sample(session, row, signal=-58.0, ssid="Home", ap="uap")
        await session.commit()
        device_id = row.id

    signal = await client.get(f"/api/v1/devices/{device_id}/signal?hours=48", headers=auth_headers)
    assert signal.status_code == 200
    pts = signal.json()
    assert len(pts) >= 1
    assert pts[0]["ssid"] == "Home"


@pytest.mark.asyncio
async def test_unknown_wireless_alert(client, auth_headers):
    await client.post(
        "/api/v1/ingest/hosts",
        headers=auth_headers,
        json={
            "subnet": "192.168.81.0/24",
            "replace": True,
            "hosts": [
                {
                    "ip": "192.168.81.9",
                    "mac": "aa:bb:cc:81:00:09",
                    "hostname": "stranger",
                    "enrichment": json.dumps(
                        {"notes": {"link": "wireless", "ssid": "Home", "signal": "-70"}}
                    ),
                }
            ],
        },
    )
    from app.config import get_settings
    from app.db import session_factory
    from sqlalchemy import select
    from app.models import Finding

    settings = get_settings()
    async with session_factory()() as session:
        created = await alert_unknown_wireless_clients(session, settings)
        assert created >= 1
        findings = (
            await session.execute(
                select(Finding).where(Finding.title == "Unknown wireless client", Finding.status == "open")
            )
        ).scalars().all()
        assert len(findings) >= 1


@pytest.mark.asyncio
async def test_ingest_accepts_channel_band_notes(client, auth_headers):
    # Ensure overview returns wireless counters without error
    overview = (await client.get("/api/v1/overview", headers=auth_headers)).json()
    assert "wireless_count" in overview
    assert "unknown_wireless_count" in overview
