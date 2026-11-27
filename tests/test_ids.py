"""IDS-lite: anomaly scoring, port drift, ARP parse, API surface."""

import json

import pytest

from app import db as dbmod
from app.ids import _parse_arp_table, handle_port_drift
from app.models import Device, Exposure
from app.risk import anomaly_score_device, finding_for_port_drift


def test_anomaly_score_unknown_and_drift():
    base = anomaly_score_device(
        is_trusted=True,
        is_known=True,
        online=True,
        open_ports=[22, 80],
        baseline_ports={22, 80},
        severities=["low"],
        identity_confidence=1.0,
    )
    drifted = anomaly_score_device(
        is_trusted=True,
        is_known=True,
        online=True,
        open_ports=[22, 80, 4444],
        baseline_ports={22, 80},
        severities=["high"],
        identity_confidence=1.0,
    )
    unknown = anomaly_score_device(
        is_trusted=False,
        is_known=False,
        online=True,
        open_ports=[],
        baseline_ports=None,
        severities=[],
        identity_confidence=0.5,
    )
    assert drifted > base
    assert unknown >= 25


def test_finding_for_port_drift_title():
    title, detail, sev, action = finding_for_port_drift("NAS", "192.168.1.10", 445, "smb", "medium")
    assert "Port drift" in title
    assert "192.168.1.10" in detail
    assert sev == "high"
    assert action


def test_parse_arp_table_ip_neigh():
    text = """
192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE
192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:02 STALE
192.168.1.50 dev eth0 lladdr 11:22:33:44:55:66 REACHABLE
"""
    by_ip = _parse_arp_table(text)
    assert len(by_ip["192.168.1.1"]) == 2
    assert by_ip["192.168.1.50"] == ["11:22:33:44:55:66"]


@pytest.mark.asyncio
async def test_ids_status_and_baseline_api(client, auth_headers):
    o = await client.get("/api/v1/overview", headers=auth_headers)
    assert o.status_code == 200
    body = o.json()
    assert "high_anomaly_count" in body
    assert "ids_open_findings" in body

    r = await client.get("/api/v1/ids/status", headers=auth_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert "signals" in data
    assert "high_anomaly_devices" in data
    assert isinstance(data["signals"], list)

    b = await client.post("/api/v1/ids/baseline", headers=auth_headers, json={})
    assert b.status_code == 200, b.text
    assert "captured" in b.json()


@pytest.mark.asyncio
async def test_trust_captures_baseline(client, auth_headers):
    await client.post("/api/v1/scans/discovery", headers=auth_headers)
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    assert devices, "demo discovery should yield devices"
    device_id = devices[0]["id"]

    # Seed an open exposure so baseline is non-empty
    async with dbmod._session_factory() as session:
        session.add(
            Exposure(
                device_id=device_id,
                port=443,
                protocol="tcp",
                service_name="https",
                severity="low",
                expected=True,
                hardening_hint="ok",
                open=True,
            )
        )
        await session.commit()

    disp = await client.post(
        f"/api/v1/devices/{device_id}/disposition",
        headers=auth_headers,
        json={"action": "trust", "confirm": False, "reason": "test"},
    )
    assert disp.status_code == 200, disp.text
    row = disp.json()["device"]
    assert row["is_trusted"] is True
    assert row.get("baseline_ports_json")
    ports = json.loads(row["baseline_ports_json"])
    assert 443 in ports


@pytest.mark.asyncio
async def test_port_drift_on_trusted(client, auth_headers):
    await client.post("/api/v1/scans/discovery", headers=auth_headers)
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    device_id = devices[0]["id"]

    async with dbmod._session_factory() as session:
        device = await session.get(Device, device_id)
        device.is_known = True
        device.is_trusted = True
        device.baseline_ports_json = json.dumps([22])
        session.add(
            Exposure(
                device_id=device_id,
                port=22,
                protocol="tcp",
                service_name="ssh",
                severity="medium",
                expected=True,
                hardening_hint="key auth",
                open=True,
            )
        )
        await session.commit()

    async with dbmod._session_factory() as session:
        device = await session.get(Device, device_id)
        signal = await handle_port_drift(
            session, device, port=3389, service="rdp", severity="high"
        )
        await session.commit()
        assert signal is not None
        assert signal.kind == "port_drift"

    findings = (await client.get("/api/v1/findings", headers=auth_headers)).json()
    assert any("Port drift" in (f.get("title") or "") for f in findings)
