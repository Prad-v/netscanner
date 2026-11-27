"""Network health report aggregation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.models import Device, Exposure, Finding, ScanState
from app.wifi_security import build_wifi_checklist


async def build_health_report(session: AsyncSession, settings: Settings) -> dict[str, Any]:
    devices = list((await session.execute(select(Device))).scalars().all())
    unknowns = [d for d in devices if not d.is_known]
    muted = [d for d in devices if getattr(d, "alert_muted", False)]
    online = [d for d in devices if d.online]
    findings = list(
        (await session.execute(select(Finding).where(Finding.status == "open"))).scalars().all()
    )
    exposures = list(
        (
            await session.execute(
                select(Exposure).where(
                    Exposure.open.is_(True),
                    Exposure.severity.in_(["high", "critical"]),
                )
            )
        )
        .scalars()
        .all()
    )
    scan = (await session.execute(select(ScanState).limit(1))).scalar_one_or_none()
    from app.services import wireless_checklist_stats
    from app.wireless import apply_live_status_to_settings, resolve_wifi_status

    wifi = await resolve_wifi_status(settings)
    apply_live_status_to_settings(settings, wifi)
    stats = await wireless_checklist_stats(session, settings)
    checks = build_wifi_checklist(settings, wifi=wifi, wireless_stats=stats)
    wifi_issues = [c for c in checks if c.status in {"warn", "fail", "unknown"}]

    last_scan = scan.last_scan_at.isoformat() + "Z" if scan and scan.last_scan_at else None
    generated = datetime.now(timezone.utc).isoformat()

    payload = {
        "generated_at": generated,
        "device_count": len(devices),
        "online_count": len(online),
        "unknown_count": len(unknowns),
        "muted_count": len(muted),
        "open_findings": len(findings),
        "high_risk_exposures": len(exposures),
        "last_scan_at": last_scan,
        "wifi_issues": [{"id": c.id, "title": c.title, "status": c.status, "detail": c.detail} for c in wifi_issues],
        "unknowns": [
            {
                "id": d.id,
                "ip": d.ip,
                "mac": d.mac,
                "hostname": d.hostname,
                "display_name": d.display_name,
                "stable_id": d.stable_id,
            }
            for d in unknowns[:50]
        ],
        "exposures": [
            {
                "device_id": e.device_id,
                "port": e.port,
                "protocol": e.protocol,
                "severity": e.severity,
                "service_name": e.service_name,
            }
            for e in exposures[:50]
        ],
    }

    lines = [
        f"# NetScanner health report",
        f"Generated: {generated}",
        "",
        f"- Devices: **{len(devices)}** ({len(online)} online)",
        f"- Unknown / untrusted: **{len(unknowns)}**",
        f"- Open findings: **{len(findings)}**",
        f"- High/critical open ports: **{len(exposures)}**",
        f"- Alert-muted devices: **{len(muted)}**",
        f"- Last LAN scan: {last_scan or 'never'}",
        "",
    ]
    if unknowns:
        lines.append("## Unknown devices")
        for d in unknowns[:20]:
            label = d.display_name or d.hostname or d.ip
            lines.append(f"- {label} · {d.ip} · {d.mac}")
        lines.append("")
    if exposures:
        lines.append("## High-risk exposures")
        for e in exposures[:20]:
            lines.append(f"- device {e.device_id}: {e.port}/{e.protocol} ({e.severity})")
        lines.append("")
    if wifi_issues:
        lines.append("## Wi‑Fi / edge checklist")
        for c in wifi_issues:
            lines.append(f"- [{c.status}] {c.title}: {c.detail}")
        lines.append("")

    summary = (
        f"{len(unknowns)} unknown, {len(findings)} open findings, "
        f"{len(exposures)} high-risk ports"
    )
    return {
        "generated_at": generated,
        "summary": summary,
        "markdown": "\n".join(lines),
        "json_payload": payload,
    }
