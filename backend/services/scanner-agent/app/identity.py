"""Persistent device identity across MAC randomization / churn."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Device, DeviceMacHistory, utcnow


def new_stable_id() -> str:
    return str(uuid.uuid4())


def _norm_host(value: str | None) -> str | None:
    if not value:
        return None
    h = value.strip().lower().rstrip(".")
    h = re.sub(r"\.local$", "", h)
    return h or None


def _norm_vendor(value: str | None) -> str | None:
    if not value:
        return None
    return re.sub(r"\s+", " ", value.strip().lower())


@dataclass
class SoftMatch:
    device: Device
    confidence: float
    reason: str


async def find_soft_match(
    session: AsyncSession,
    *,
    ip: str,
    hostname: str | None,
    vendor: str | None,
    router_client_id: str | None = None,
) -> SoftMatch | None:
    """Match a new MAC to an existing device when identity signals agree."""
    host_n = _norm_host(hostname)
    vendor_n = _norm_vendor(vendor)
    candidates = list((await session.execute(select(Device))).scalars().all())
    best: SoftMatch | None = None

    for device in candidates:
        # Soft-match only within the same /24 — prevents cross-subnet collapses
        # (e.g. multi-subnet demo inventories with similar hostnames).
        try:
            same_subnet = ".".join(ip.split(".")[:3]) == ".".join(device.ip.split(".")[:3])
        except Exception:
            same_subnet = False
        if not same_subnet:
            continue

        score = 0.15  # same-subnet base
        reasons: list[str] = ["same_subnet"]

        if router_client_id:
            notes = (device.notes or "") + " " + (device.enrichment or "")
            if router_client_id in notes:
                score += 0.55
                reasons.append("router_client_id")

        dh = _norm_host(device.hostname) or _norm_host(device.display_name)
        if host_n and dh and host_n == dh:
            score += 0.4
            reasons.append("hostname")
        elif host_n and dh and (host_n in dh or dh in host_n) and len(host_n) >= 4:
            score += 0.25
            reasons.append("hostname_partial")

        dv = _norm_vendor(device.vendor)
        if vendor_n and dv and (vendor_n == dv or vendor_n in dv or dv in vendor_n):
            score += 0.2
            reasons.append("vendor")

        if score >= 0.55 and (best is None or score > best.confidence):
            best = SoftMatch(device=device, confidence=min(0.95, score), reason=",".join(reasons))

    return best


async def record_mac_history(
    session: AsyncSession,
    *,
    device_id: int,
    mac: str,
) -> None:
    row = (
        await session.execute(
            select(DeviceMacHistory).where(
                DeviceMacHistory.device_id == device_id,
                DeviceMacHistory.mac == mac,
            )
        )
    ).scalar_one_or_none()
    now = utcnow()
    if row:
        row.last_seen = now
    else:
        session.add(
            DeviceMacHistory(
                device_id=device_id,
                mac=mac,
                first_seen=now,
                last_seen=now,
            )
        )


async def ensure_stable_id(device: Device) -> str:
    if not device.stable_id:
        device.stable_id = new_stable_id()
    return device.stable_id


async def list_mac_history(session: AsyncSession, device_id: int) -> list[dict]:
    rows = (
        await session.execute(
            select(DeviceMacHistory)
            .where(DeviceMacHistory.device_id == device_id)
            .order_by(DeviceMacHistory.last_seen.desc())
        )
    ).scalars().all()
    return [
        {
            "mac": r.mac,
            "first_seen": r.first_seen.isoformat() + "Z" if r.first_seen else None,
            "last_seen": r.last_seen.isoformat() + "Z" if r.last_seen else None,
        }
        for r in rows
    ]
