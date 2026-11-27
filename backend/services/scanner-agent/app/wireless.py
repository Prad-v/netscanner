"""Wireless enrichment helpers: notes parsing, signal history, unknown-client alerts."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.models import AccessPoint, Device, DeviceEvent, Finding, WifiSignalSample, utcnow
from app.notify import notify_event
from app.wifi_aps import AccessPointInfo, fetch_access_points
from app.wifi_detect import WifiStatus, detect_host_wifi, merge_wifi_status, normalize_security

logger = logging.getLogger(__name__)


def parse_enrichment_notes(enrichment: str | None) -> dict[str, Any]:
    if not enrichment:
        return {}
    try:
        blob = json.loads(enrichment)
    except (TypeError, json.JSONDecodeError):
        return {}
    notes = blob.get("notes") if isinstance(blob, dict) else None
    return notes if isinstance(notes, dict) else {}


def wireless_fields_from_device(device: Device) -> dict[str, Any]:
    notes = parse_enrichment_notes(device.enrichment)
    link = notes.get("link")
    if link not in {"wired", "wireless"}:
        link = None
    signal = notes.get("signal")
    signal_val: float | None = None
    if signal is not None and str(signal).strip():
        try:
            signal_val = float(signal)
        except (TypeError, ValueError):
            signal_val = None
    return {
        "link_type": link,
        "wifi_ssid": notes.get("ssid") or None,
        "wifi_ap": notes.get("ap") or None,
        "wifi_signal": signal_val,
        "wifi_channel": _int_or_none(notes.get("channel")),
        "wifi_band": notes.get("band") or None,
    }


def _int_or_none(val: Any) -> int | None:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def guest_ssid_set(settings: Settings) -> set[str]:
    raw = getattr(settings, "wifi_guest_ssids", "") or ""
    return {s.strip().lower() for s in raw.split(",") if s.strip()}


def expected_ssid_set(settings: Settings) -> set[str]:
    raw = getattr(settings, "wifi_expected_ssids", "") or ""
    expected = {s.strip().lower() for s in raw.split(",") if s.strip()}
    if settings.wifi_ssid and settings.wifi_ssid.strip():
        expected.add(settings.wifi_ssid.strip().lower())
    return expected


def is_guest_ssid(ssid: str | None, settings: Settings) -> bool:
    if not ssid:
        return False
    return ssid.strip().lower() in guest_ssid_set(settings)


async def resolve_wifi_status(settings: Settings) -> WifiStatus:
    host = await detect_host_wifi()
    return merge_wifi_status(
        host,
        env_ssid=settings.wifi_ssid or "",
        env_security=settings.wifi_security or "",
    )


async def record_signal_sample(
    session: AsyncSession,
    device: Device,
    *,
    signal: float | None,
    ssid: str | None = None,
    ap: str | None = None,
    channel: int | None = None,
    band: str | None = None,
) -> WifiSignalSample | None:
    if signal is None and not ssid and not ap:
        return None
    sample = WifiSignalSample(
        device_id=device.id,
        sampled_at=utcnow(),
        signal=signal,
        ssid=ssid,
        ap=ap,
        channel=channel,
        band=band,
    )
    session.add(sample)
    return sample


async def prune_signal_samples(session: AsyncSession, settings: Settings) -> int:
    days = max(1, int(getattr(settings, "presence_days", 14) or 14))
    cutoff = utcnow() - timedelta(days=days)
    result = await session.execute(delete(WifiSignalSample).where(WifiSignalSample.sampled_at < cutoff))
    return result.rowcount or 0


async def signal_timeline(
    session: AsyncSession,
    device_id: int,
    *,
    hours: int = 48,
) -> list[dict[str, Any]]:
    since = utcnow() - timedelta(hours=max(1, hours))
    rows = (
        await session.execute(
            select(WifiSignalSample)
            .where(WifiSignalSample.device_id == device_id, WifiSignalSample.sampled_at >= since)
            .order_by(WifiSignalSample.sampled_at.asc())
        )
    ).scalars().all()
    return [
        {
            "sampled_at": r.sampled_at.isoformat() + "Z",
            "signal": r.signal,
            "ssid": r.ssid,
            "ap": r.ap,
            "channel": r.channel,
            "band": r.band,
        }
        for r in rows
    ]


async def sync_access_points(session: AsyncSession, settings: Settings) -> list[AccessPoint]:
    infos = await fetch_access_points(
        provider=settings.firewall_provider,
        firewall_url=settings.firewall_url,
        firewall_api_key=settings.firewall_api_key,
        verify_tls=settings.firewall_verify_tls,
    )
    if not infos:
        existing = list((await session.execute(select(AccessPoint))).scalars().all())
        return existing

    by_key: dict[str, AccessPoint] = {}
    for row in (await session.execute(select(AccessPoint))).scalars().all():
        by_key[row.ap_id] = row

    seen: set[str] = set()
    now = utcnow()
    for info in infos:
        seen.add(info.ap_id)
        row = by_key.get(info.ap_id)
        radios_json = json.dumps(info.radios) if info.radios else None
        if row is None:
            row = AccessPoint(
                ap_id=info.ap_id,
                name=info.name,
                mac=info.mac,
                model=info.model,
                ip=info.ip,
                adopted=info.adopted,
                state=info.state,
                clients=info.clients,
                radios_json=radios_json,
                source=info.source,
                last_seen=now,
            )
            session.add(row)
            by_key[info.ap_id] = row
        else:
            row.name = info.name or row.name
            row.mac = info.mac or row.mac
            row.model = info.model or row.model
            row.ip = info.ip or row.ip
            row.adopted = info.adopted if info.adopted is not None else row.adopted
            row.state = info.state or row.state
            row.clients = info.clients if info.clients is not None else row.clients
            row.radios_json = radios_json or row.radios_json
            row.source = info.source
            row.last_seen = now
            row.updated_at = now

    # Soft-offline APs not seen this sync
    for ap_id, row in by_key.items():
        if ap_id not in seen and row.state != "offline":
            row.state = "offline"
            row.updated_at = now

    await session.commit()
    return list((await session.execute(select(AccessPoint).order_by(AccessPoint.name))).scalars().all())


def access_point_to_dict(row: AccessPoint) -> dict[str, Any]:
    radios = None
    if row.radios_json:
        try:
            radios = json.loads(row.radios_json)
        except json.JSONDecodeError:
            radios = None
    return {
        "id": row.id,
        "ap_id": row.ap_id,
        "name": row.name,
        "mac": row.mac,
        "model": row.model,
        "ip": row.ip,
        "adopted": row.adopted,
        "state": row.state,
        "clients": row.clients,
        "radios": radios,
        "source": row.source,
        "first_seen": row.first_seen.isoformat() + "Z" if row.first_seen else None,
        "last_seen": row.last_seen.isoformat() + "Z" if row.last_seen else None,
    }


async def alert_unknown_wireless_clients(
    session: AsyncSession,
    settings: Settings,
) -> int:
    """Create findings/events for unknown wireless clients (own APs / LAN only)."""
    if not getattr(settings, "wifi_alert_unknown_clients", True):
        return 0

    devices = list((await session.execute(select(Device).where(Device.online.is_(True)))).scalars().all())
    created = 0
    for device in devices:
        fields = wireless_fields_from_device(device)
        if fields.get("link_type") != "wireless":
            continue
        if device.is_known or device.is_trusted:
            continue
        if getattr(device, "alert_muted", False):
            continue

        title = "Unknown wireless client"
        ssid = fields.get("wifi_ssid") or "unknown SSID"
        detail = (
            f"{device.display_name or device.hostname or device.ip} "
            f"({device.mac}) on {ssid}"
            + (f" via AP {fields['wifi_ap']}" if fields.get("wifi_ap") else "")
        )

        existing = (
            await session.execute(
                select(Finding).where(
                    Finding.device_id == device.id,
                    Finding.title == title,
                    Finding.status == "open",
                )
            )
        ).scalar_one_or_none()
        if existing:
            continue

        finding = Finding(
            device_id=device.id,
            title=title,
            detail=detail,
            severity="medium",
            recommended_action="Trust if household, Guest if visitor IoT, or Block if unrecognised.",
            status="open",
        )
        session.add(finding)
        session.add(
            DeviceEvent(
                device_id=device.id,
                event_type="unknown_wireless",
                message=detail,
                severity="medium",
            )
        )
        await notify_event(
            settings,
            event_type="unknown_wireless",
            message=detail,
            severity="medium",
            device={
                "id": device.id,
                "ip": device.ip,
                "mac": device.mac,
                "hostname": device.hostname,
                "is_known": device.is_known,
                "wifi_ssid": fields.get("wifi_ssid"),
                "link_type": "wireless",
            },
        )
        created += 1

    if created:
        await session.commit()
    return created


async def alert_unexpected_ssids(
    session: AsyncSession,
    settings: Settings,
    wifi: WifiStatus | None = None,
) -> int:
    """Warn when the agent is associated to an unexpected SSID (own-network hygiene)."""
    expected = expected_ssid_set(settings)
    if not expected:
        return 0
    status = wifi or await resolve_wifi_status(settings)
    if not status.ssid:
        return 0
    if status.ssid.strip().lower() in expected:
        return 0

    title = "Unexpected Wi‑Fi association"
    detail = f"Agent associated to SSID '{status.ssid}' which is not in the expected list."
    existing = (
        await session.execute(
            select(Finding).where(Finding.title == title, Finding.status == "open")
        )
    ).scalar_one_or_none()
    if existing:
        existing.detail = detail
        existing.updated_at = utcnow()
        await session.commit()
        return 0

    session.add(
        Finding(
            device_id=None,
            title=title,
            detail=detail,
            severity="high",
            recommended_action="Confirm you are on your home network or update NETSCANNER_WIFI_EXPECTED_SSIDS.",
            status="open",
        )
    )
    session.add(
        DeviceEvent(
            device_id=None,
            event_type="unexpected_ssid",
            message=detail,
            severity="high",
        )
    )
    await notify_event(
        settings,
        event_type="unexpected_ssid",
        message=detail,
        severity="high",
        force=True,
    )
    await session.commit()
    return 1


async def sample_wireless_from_devices(session: AsyncSession, settings: Settings) -> int:
    """Record signal samples for online wireless devices from enrichment notes."""
    devices = list((await session.execute(select(Device).where(Device.online.is_(True)))).scalars().all())
    n = 0
    for device in devices:
        fields = wireless_fields_from_device(device)
        if fields.get("link_type") != "wireless" and fields.get("wifi_signal") is None:
            continue
        if fields.get("wifi_signal") is None and not fields.get("wifi_ssid"):
            continue
        await record_signal_sample(
            session,
            device,
            signal=fields.get("wifi_signal"),
            ssid=fields.get("wifi_ssid"),
            ap=fields.get("wifi_ap"),
            channel=fields.get("wifi_channel"),
            band=fields.get("wifi_band"),
        )
        n += 1
    if n:
        await session.commit()
    await prune_signal_samples(session, settings)
    await session.commit()
    return n


def apply_live_status_to_settings(settings: Settings, status: WifiStatus) -> Settings:
    """Mutate ephemeral settings hints used by the checklist (not persisted)."""
    if status.ssid:
        settings.wifi_ssid = status.ssid
    if status.security and status.security != "unknown":
        settings.wifi_security = status.security
    settings._wifi_status = status  # type: ignore[attr-defined]
    return settings


def security_from_status_or_settings(settings: Settings) -> str:
    status = getattr(settings, "_wifi_status", None)
    if status and getattr(status, "security", None):
        return normalize_security(status.security)
    return normalize_security(settings.wifi_security or "unknown")
