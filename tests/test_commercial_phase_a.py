"""Phase A: identity, alerts, disposition."""

from unittest.mock import AsyncMock, patch

import pytest

from app.identity import find_soft_match, new_stable_id
from app.models import Device
from app.notify import _in_quiet_hours, sign_payload
from app.config import Settings


def test_stable_id_format():
    sid = new_stable_id()
    assert len(sid) == 36
    assert sid.count("-") == 4


def test_quiet_hours_wrap():
    s = Settings(notify_quiet_start_hour=22, notify_quiet_end_hour=6)
    from datetime import datetime, timezone

    assert _in_quiet_hours(s, datetime(2026, 1, 1, 23, tzinfo=timezone.utc))
    assert _in_quiet_hours(s, datetime(2026, 1, 1, 3, tzinfo=timezone.utc))
    assert not _in_quiet_hours(s, datetime(2026, 1, 1, 12, tzinfo=timezone.utc))


def test_sign_payload():
    sig = sign_payload("secret", b'{"a":1}')
    assert len(sig) == 64


@pytest.mark.asyncio
async def test_soft_match_by_hostname(client, auth_headers):
    # Seed a known device via API settings/consent already in conftest
    from app.db import session_factory
    from app.identity import find_soft_match
    from app.models import Device, utcnow
    from sqlalchemy.ext.asyncio import AsyncSession

    # Use ASGI client DB: create via discovery-like insert through session from app
    from app import db as dbmod

    async with dbmod._session_factory() as session:
        d = Device(
            stable_id=new_stable_id(),
            mac="aa:bb:cc:dd:ee:01",
            ip="10.255.0.50",
            hostname="iphone-pradv",
            vendor="Apple",
            is_known=True,
            first_seen=utcnow(),
            last_seen=utcnow(),
            online=False,
        )
        session.add(d)
        await session.commit()

        match = await find_soft_match(
            session,
            ip="10.255.0.51",
            hostname="iphone-pradv",
            vendor="Apple Inc",
        )
        assert match is not None
        assert match.device.id == d.id
        assert match.confidence >= 0.55


@pytest.mark.asyncio
async def test_disposition_trust(client, auth_headers):
    # Create device via patch after listing demo hosts
    r = await client.post("/api/v1/scans/discovery", headers=auth_headers)
    assert r.status_code == 200, r.text
    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    assert devices
    target = next((d for d in devices if not d.get("is_trusted")), devices[0])
    r2 = await client.post(
        f"/api/v1/devices/{target['id']}/disposition",
        headers=auth_headers,
        json={"action": "trust", "confirm": False},
    )
    assert r2.status_code == 200, r2.text
    body = r2.json()
    assert body["device"]["is_trusted"] is True
    assert body["device"]["is_known"] is True
    assert body["device"].get("stable_id")


@pytest.mark.asyncio
async def test_push_register(client, auth_headers):
    r = await client.post(
        "/api/v1/push/register",
        headers=auth_headers,
        json={"platform": "ntfy", "token": "https://ntfy.sh/demo-topic", "label": "phone"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["message"] in {"registered", "updated"}


@pytest.mark.asyncio
async def test_settings_alert_fields(client, auth_headers):
    r = await client.put(
        "/api/v1/settings",
        headers=auth_headers,
        json={
            "notify_quiet_start_hour": 23,
            "notify_quiet_end_hour": 7,
            "notify_unknown_only": True,
            "notify_webhook_url": "https://ntfy.sh/test",
        },
    )
    assert r.status_code == 200, r.text
    s = r.json()["settings"]
    assert s["notify_quiet_start_hour"] == 23
    assert s["notify_unknown_only"] is True
