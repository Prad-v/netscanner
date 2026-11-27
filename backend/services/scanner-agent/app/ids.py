"""Defensive home-LAN intrusion signals (no exploit tooling).

Detects: trusted-device port drift, roster anomalies, ARP/IP conflicts,
suspicious extra DHCP-like listeners, DNS health anomalies.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config import Settings
from app.discovery import normalize_mac
from app.models import Device, Exposure, Finding, utcnow
from app.network_scope import detect_default_subnet, ip_in_subnets, normalize_subnets
from app.risk import (
    anomaly_score_device,
    finding_for_arp_conflict,
    finding_for_dns_anomaly,
    finding_for_port_drift,
    finding_for_rogue_dhcp,
)

logger = logging.getLogger(__name__)


@dataclass
class IdsSignal:
    kind: str
    severity: str
    title: str
    detail: str
    device_id: int | None = None
    recommended_action: str | None = None


def _label(device: Device) -> str:
    return device.display_name or device.hostname or device.ip


def baseline_ports_set(device: Device) -> set[int] | None:
    raw = getattr(device, "baseline_ports_json", None)
    if not raw:
        return None
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            return {int(p) for p in data}
    except Exception:
        return None
    return None


def set_baseline_from_open(device: Device) -> None:
    ports = sorted({e.port for e in (device.exposures or []) if e.open})
    device.baseline_ports_json = json.dumps(ports)
    device.baseline_captured_at = utcnow()


async def ensure_open_finding(
    session: AsyncSession,
    *,
    device_id: int | None,
    title: str,
    detail: str,
    severity: str,
    action: str,
) -> Finding | None:
    q = select(Finding).where(Finding.title == title, Finding.status == "open")
    if device_id is None:
        q = q.where(Finding.device_id.is_(None))
    else:
        q = q.where(Finding.device_id == device_id)
    existing = (await session.execute(q)).scalar_one_or_none()
    if existing:
        existing.detail = detail
        existing.severity = severity
        existing.recommended_action = action
        existing.updated_at = datetime.utcnow()
        return None
    row = Finding(
        device_id=device_id,
        title=title,
        detail=detail,
        severity=severity,
        recommended_action=action,
        status="open",
    )
    session.add(row)
    return row


async def handle_port_drift(
    session: AsyncSession,
    device: Device,
    *,
    port: int,
    service: str,
    severity: str,
    reopened: bool = False,
) -> IdsSignal | None:
    """Raise finding + signal when a trusted device gains a new/reopened port."""
    if not device.is_trusted:
        return None
    baseline = baseline_ports_set(device)
    if baseline is not None and port in baseline and not reopened:
        return None
    title, detail, sev, action = finding_for_port_drift(
        _label(device), device.ip, port, service, severity, reopened=reopened
    )
    created = await ensure_open_finding(
        session,
        device_id=device.id,
        title=title,
        detail=detail,
        severity=sev,
        action=action,
    )
    if created is None and not reopened:
        # Already have open finding for this title — still emit signal once per scan via caller
        pass
    return IdsSignal(
        kind="port_drift",
        severity=sev,
        title=title,
        detail=detail,
        device_id=device.id,
        recommended_action=action,
    )


def rescore_anomalies(devices: list[Device]) -> None:
    for device in devices:
        open_ports = [e.port for e in (device.exposures or []) if e.open]
        sevs = [e.severity for e in (device.exposures or []) if e.open]
        baseline = baseline_ports_set(device)
        device.anomaly_score = anomaly_score_device(
            is_trusted=device.is_trusted,
            is_known=device.is_known,
            online=device.online,
            open_ports=open_ports,
            baseline_ports=baseline,
            severities=sevs,
            identity_confidence=float(getattr(device, "identity_confidence", 1.0) or 1.0),
        )


async def capture_baselines_for_trusted(session: AsyncSession) -> int:
    """Snapshot current open ports as baseline for trusted devices missing one."""
    devices = (
        await session.execute(
            select(Device)
            .where(Device.is_trusted.is_(True))
            .options(selectinload(Device.exposures))
        )
    ).scalars().all()
    n = 0
    for device in devices:
        if baseline_ports_set(device) is None:
            set_baseline_from_open(device)
            n += 1
    if n:
        await session.commit()
    return n


def _parse_arp_table(text: str) -> dict[str, list[str]]:
    """Map IP -> list of MACs from `ip neigh` or `arp -an` style output."""
    by_ip: dict[str, list[str]] = defaultdict(list)
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        # ip neigh: 192.168.1.10 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
        parts = line.replace("(", " ").replace(")", " ").split()
        ip = None
        mac = None
        for i, p in enumerate(parts):
            if p.count(".") == 3 and p[0].isdigit():
                ip = p
            if p.lower() == "lladdr" and i + 1 < len(parts):
                mac = parts[i + 1]
            if p.count(":") == 5 and len(p) >= 11:
                mac = p
        if ip and mac and mac.lower() not in {"<incomplete>", "(incomplete)"}:
            try:
                mac_n = normalize_mac(mac)
            except Exception:
                continue
            if mac_n not in by_ip[ip]:
                by_ip[ip].append(mac_n)
    return dict(by_ip)


async def read_neighbor_table() -> dict[str, list[str]]:
    for cmd in (["ip", "neigh"], ["arp", "-an"]):
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            parsed = _parse_arp_table(out.decode("utf-8", errors="ignore"))
            if parsed:
                return parsed
        except Exception as exc:
            logger.debug("neighbor table via %s failed: %s", cmd, exc)
    return {}


async def detect_arp_conflicts(
    session: AsyncSession,
    settings: Settings,
    *,
    neigh: dict[str, list[str]] | None = None,
) -> list[IdsSignal]:
    signals: list[IdsSignal] = []
    neigh = neigh if neigh is not None else await read_neighbor_table()
    scope = settings.subnet or detect_default_subnet() or ""
    try:
        scope_n = normalize_subnets(scope) if scope else ""
    except ValueError:
        scope_n = scope

    # Conflicts inside neighbor table
    for ip, macs in neigh.items():
        if scope_n and not ip_in_subnets(ip, scope_n):
            continue
        if len(macs) < 2:
            continue
        title, detail, sev, action = finding_for_arp_conflict(ip, macs)
        await ensure_open_finding(
            session, device_id=None, title=title, detail=detail, severity=sev, action=action
        )
        signals.append(
            IdsSignal(kind="arp_conflict", severity=sev, title=title, detail=detail, recommended_action=action)
        )

    # Inventory MAC vs neighbor MAC mismatch for same IP
    devices = list((await session.execute(select(Device).where(Device.online.is_(True)))).scalars().all())
    for device in devices:
        macs = neigh.get(device.ip) or []
        if not macs:
            continue
        if device.mac and device.mac not in macs and not device.mac.startswith("02:00:00"):
            title = f"ARP/inventory MAC mismatch for {device.ip}"
            detail = (
                f"{_label(device)} is stored as {device.mac} but neighbor table shows {', '.join(macs)}. "
                "Possible spoofing or stale ARP."
            )
            action = "Re-run discovery; if mismatch persists, quarantine the MAC and check switch CAM."
            await ensure_open_finding(
                session,
                device_id=device.id,
                title=title,
                detail=detail,
                severity="high",
                action=action,
            )
            signals.append(
                IdsSignal(
                    kind="arp_mismatch",
                    severity="high",
                    title=title,
                    detail=detail,
                    device_id=device.id,
                    recommended_action=action,
                )
            )
    return signals


async def _tcp_open(ip: str, port: int, timeout: float = 0.4) -> bool:
    try:
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def detect_rogue_dhcp_listeners(
    session: AsyncSession,
    settings: Settings,
    devices: list[Device] | None = None,
) -> list[IdsSignal]:
    """Soft signal: unexpected hosts with TCP/67 (admin UI) — not a full DHCP probe."""
    devices = devices or list(
        (await session.execute(select(Device).where(Device.online.is_(True)))).scalars().all()
    )
    signals: list[IdsSignal] = []
    # Expected DHCP servers: gateway-ish .1/.254 or device_type router
    for device in devices:
        if device.device_type == "router" or device.ip.endswith(".1") or device.ip.endswith(".254"):
            continue
        if device.is_trusted and device.device_type in {"nas", "server"}:
            # still check but lower priority — skip soft TCP check noise
            pass
        open67 = await _tcp_open(device.ip, 67)
        if not open67:
            continue
        title, detail, sev, action = finding_for_rogue_dhcp(_label(device), device.ip)
        await ensure_open_finding(
            session,
            device_id=device.id,
            title=title,
            detail=detail,
            severity=sev,
            action=action,
        )
        signals.append(
            IdsSignal(
                kind="rogue_dhcp_hint",
                severity=sev,
                title=title,
                detail=detail,
                device_id=device.id,
                recommended_action=action,
            )
        )
    return signals


async def detect_dns_anomaly(session: AsyncSession, settings: Settings, *, dns_ok: bool | None) -> list[IdsSignal]:
    signals: list[IdsSignal] = []
    if dns_ok is False:
        title, detail, sev, action = finding_for_dns_anomaly(settings.wan_check_dns or "dns.google")
        await ensure_open_finding(
            session, device_id=None, title=title, detail=detail, severity=sev, action=action
        )
        signals.append(
            IdsSignal(kind="dns_anomaly", severity=sev, title=title, detail=detail, recommended_action=action)
        )
    return signals


async def run_ids_checks(session: AsyncSession, settings: Settings) -> dict[str, Any]:
    """Full defensive IDS pass used by monitor / API."""
    from app.wan_health import latest_wan

    neigh = await read_neighbor_table()
    arp_signals = await detect_arp_conflicts(session, settings, neigh=neigh)
    dhcp_signals = await detect_rogue_dhcp_listeners(session, settings)
    wan = await latest_wan(session)
    dns_signals = await detect_dns_anomaly(
        session, settings, dns_ok=None if not wan else wan.get("dns_ok")
    )

    devices = (
        await session.execute(select(Device).options(selectinload(Device.exposures)))
    ).scalars().all()
    captured = 0
    for device in devices:
        if device.is_trusted and baseline_ports_set(device) is None:
            set_baseline_from_open(device)
            captured += 1
    rescore_anomalies(list(devices))
    await session.commit()

    signals = arp_signals + dhcp_signals + dns_signals
    return {
        "signals": [
            {
                "kind": s.kind,
                "severity": s.severity,
                "title": s.title,
                "detail": s.detail,
                "device_id": s.device_id,
                "recommended_action": s.recommended_action,
            }
            for s in signals
        ],
        "arp_neighbors": sum(len(v) for v in neigh.values()),
        "baselines_captured": captured,
        "high_anomaly_devices": sum(1 for d in devices if (d.anomaly_score or 0) >= 40),
    }
