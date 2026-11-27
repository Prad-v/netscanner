"""Orchestration: discovery upsert, exposure inventory, monitoring, findings."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config import Settings
from app.dhcp import collect_dhcp_hints
from app.discovery import DiscoveredHost, discover_devices_multi, normalize_mac
from app.enrich import ProbeFlags, enrich_many, enrichment_to_json
from app.exposure import inventory_hosts
from app.models import (
    ConsentState,
    Device,
    DeviceEvent,
    Exposure,
    Finding,
    FirewallAction,
    PresenceSample,
    ScanRun,
    ScanState,
)
from app.network_scope import (
    detect_default_subnet,
    ip_in_subnets,
    normalize_subnets,
    subnet_list,
)
from app.notify import notify_event
from app.oui import brand_from_vendor, vendor_from_mac
from app.risk import finding_for_exposure, finding_for_unknown_device, score_device
from app.router_inventory import fetch_router_hosts, merge_host_lists
from app.wifi_security import build_wifi_checklist

logger = logging.getLogger(__name__)


async def get_or_create_consent(session: AsyncSession) -> ConsentState:
    row = (await session.execute(select(ConsentState).limit(1))).scalar_one_or_none()
    if row:
        return row
    row = ConsentState(own_network_confirmed=False)
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


async def set_consent(
    session: AsyncSession,
    *,
    confirmed: bool,
    subnet_scope: str | None,
    settings: Settings,
) -> ConsentState:
    raw = subnet_scope or settings.subnet or detect_default_subnet()
    if not raw:
        raise ValueError("No private LAN subnet detected — join Wi‑Fi and set a subnet")
    normalized = normalize_subnets(raw)
    row = await get_or_create_consent(session)
    row.own_network_confirmed = confirmed
    row.confirmed_at = datetime.utcnow() if confirmed else None
    row.subnet_scope = normalized
    await session.commit()
    await session.refresh(row)
    return row


def resolve_subnet(consent: ConsentState, settings: Settings) -> str:
    """Return canonical comma-separated subnet scope (one or many)."""
    subnet = settings.subnet or consent.subnet_scope or detect_default_subnet()
    if not subnet:
        if settings.force_demo:
            subnet = "10.255.0.0/24"
        else:
            raise ValueError("No private LAN subnet detected — join Wi‑Fi and re-run make local")
    return normalize_subnets(subnet)


def resolve_subnets(consent: ConsentState, settings: Settings) -> list[str]:
    return subnet_list(resolve_subnet(consent, settings))


async def scanning_allowed(session: AsyncSession, settings: Settings) -> bool:
    consent = await get_or_create_consent(session)
    return bool(consent.own_network_confirmed or settings.own_network_confirmed)


async def add_event(
    session: AsyncSession,
    *,
    device_id: int | None,
    event_type: str,
    message: str,
    severity: str = "info",
) -> None:
    session.add(
        DeviceEvent(
            device_id=device_id,
            event_type=event_type,
            message=message,
            severity=severity,
        )
    )


def _device_label(device: Device) -> str:
    return device.display_name or device.hostname or device.ip


def _hour_bucket(dt: datetime) -> datetime:
    return dt.replace(minute=0, second=0, microsecond=0)


async def get_or_create_scan_state(session: AsyncSession) -> ScanState:
    row = (await session.execute(select(ScanState).limit(1))).scalar_one_or_none()
    if row:
        return row
    row = ScanState()
    session.add(row)
    await session.flush()
    return row


async def record_scan_success(
    session: AsyncSession,
    *,
    source: str,
    count: int,
    subnet: str,
) -> ScanState:
    row = await get_or_create_scan_state(session)
    row.last_scan_at = datetime.utcnow()
    row.last_scan_source = source
    row.last_scan_count = count
    row.last_scan_subnet = subnet
    row.updated_at = datetime.utcnow()
    await session.commit()
    await session.refresh(row)
    return row


async def begin_scan_run(
    session: AsyncSession,
    *,
    scan_type: str,
    source: str,
    subnet: str | None = None,
) -> ScanRun:
    run = ScanRun(
        scan_type=scan_type,
        source=source,
        subnet=subnet,
        status="running",
        started_at=datetime.utcnow(),
    )
    session.add(run)
    await session.commit()
    await session.refresh(run)
    return run


async def finish_scan_run(
    session: AsyncSession,
    run: ScanRun,
    *,
    status: str,
    device_count: int = 0,
    detail: dict[str, Any] | None = None,
    error_message: str | None = None,
) -> ScanRun:
    run.status = status
    run.device_count = device_count
    run.detail_json = json.dumps(detail or {}, default=str)
    run.error_message = error_message
    run.finished_at = datetime.utcnow()
    await session.commit()
    await session.refresh(run)
    return run


async def list_scan_runs(session: AsyncSession, *, limit: int = 50) -> list[ScanRun]:
    rows = (
        await session.execute(
            select(ScanRun).order_by(ScanRun.started_at.desc()).limit(min(limit, 200))
        )
    ).scalars().all()
    return list(rows)


async def record_presence_samples(session: AsyncSession, devices: list[Device]) -> None:
    now = datetime.utcnow()
    bucket = _hour_bucket(now)
    for device in devices:
        existing = (
            await session.execute(
                select(PresenceSample).where(
                    PresenceSample.device_id == device.id,
                    PresenceSample.bucket_hour == bucket,
                )
            )
        ).scalar_one_or_none()
        if existing is None:
            session.add(
                PresenceSample(
                    device_id=device.id,
                    bucket_hour=bucket,
                    online=device.online,
                    samples=1,
                )
            )
        else:
            existing.samples += 1
            # Prefer online if seen online any time this hour
            existing.online = existing.online or device.online
    await session.flush()


async def presence_timeline(
    session: AsyncSession,
    device_id: int,
    *,
    days: int = 7,
) -> list[dict]:
    since = datetime.utcnow() - timedelta(days=max(1, days))
    rows = (
        await session.execute(
            select(PresenceSample)
            .where(
                PresenceSample.device_id == device_id,
                PresenceSample.bucket_hour >= since,
            )
            .order_by(PresenceSample.bucket_hour.asc())
        )
    ).scalars().all()
    return [
        {
            "bucket_hour": r.bucket_hour.isoformat() + "Z",
            "online": r.online,
            "samples": r.samples,
        }
        for r in rows
    ]


async def _apply_discovered_hosts(
    session: AsyncSession,
    discovered: list[DiscoveredHost],
    *,
    subnet: str,
    replace: bool = False,
    settings: Settings | None = None,
) -> list[Device]:
    now = datetime.utcnow()
    seen_ids: list[int] = []
    notify_queue: list[tuple[str, str, str, dict]] = []
    scope = normalize_subnets(subnet)  # validate one or many CIDRs

    for host in discovered:
        mac = normalize_mac(host.mac) if host.mac else None
        if not mac:
            last = int(host.ip.split(".")[-1])
            mac = f"02:00:00:00:{last:02x}:01"
        vendor = host.vendor or vendor_from_mac(mac)

        existing = (
            await session.execute(select(Device).where(Device.mac == mac))
        ).scalar_one_or_none()
        if existing is None:
            existing = (
                await session.execute(select(Device).where(Device.ip == host.ip))
            ).scalar_one_or_none()

        if existing is None:
            device = Device(
                mac=mac,
                ip=host.ip,
                hostname=host.hostname,
                vendor=vendor,
                brand=host.brand or brand_from_vendor(vendor),
                model=host.model,
                device_type=host.device_type,
                os_guess=host.os_guess,
                protocols=host.protocols,
                enrichment=host.enrichment,
                is_known=False,
                is_trusted=False,
                first_seen=now,
                last_seen=now,
                online=True,
            )
            session.add(device)
            await session.flush()
            msg = f"New device discovered: {_device_label(device)} ({mac})"
            await add_event(
                session,
                device_id=device.id,
                event_type="device_joined",
                message=msg,
                severity="high",
            )
            title, detail, sev, action = finding_for_unknown_device(host.hostname, host.ip)
            session.add(
                Finding(
                    device_id=device.id,
                    title=title,
                    detail=detail,
                    severity=sev,
                    recommended_action=action,
                    status="open",
                )
            )
            notify_queue.append(
                (
                    "device_joined",
                    msg,
                    "high",
                    {
                        "id": device.id,
                        "ip": device.ip,
                        "mac": device.mac,
                        "hostname": device.hostname,
                        "display_name": device.display_name,
                    },
                )
            )
            seen_ids.append(device.id)
        else:
            was_offline = not existing.online
            existing.ip = host.ip
            # Prefer real MACs over locally-administered placeholders.
            if mac and (not mac.startswith("02:00:00") or existing.mac.startswith("02:00:00")):
                existing.mac = mac
            if host.hostname:
                # Always refresh protocol hostname; custom labels live in display_name.
                existing.hostname = host.hostname
            if vendor:
                existing.vendor = vendor
                existing.brand = existing.brand or brand_from_vendor(vendor)
            if host.brand:
                existing.brand = host.brand
            if host.model:
                existing.model = host.model
            if host.device_type:
                existing.device_type = host.device_type
            if host.os_guess:
                existing.os_guess = host.os_guess
            if host.protocols:
                existing.protocols = host.protocols
            if host.enrichment:
                existing.enrichment = host.enrichment
            existing.last_seen = now
            existing.online = True
            if was_offline:
                msg = f"Device back online: {_device_label(existing)}"
                await add_event(
                    session,
                    device_id=existing.id,
                    event_type="device_online",
                    message=msg,
                    severity="info",
                )
                notify_queue.append(
                    (
                        "device_online",
                        msg,
                        "info",
                        {
                            "id": existing.id,
                            "ip": existing.ip,
                            "mac": existing.mac,
                            "hostname": existing.hostname,
                            "display_name": existing.display_name,
                        },
                    )
                )
            seen_ids.append(existing.id)

    all_devices = list((await session.execute(select(Device))).scalars().all())
    stale = [d for d in all_devices if d.id not in seen_ids]

    for device in stale:
        in_scope = ip_in_subnets(device.ip, scope)
        # Soft-replace: keep in-scope history (mark offline). Prune out-of-scope leftovers
        # (e.g. demo 10.255 → live 192.168) so inventory stays clean.
        if replace and not in_scope:
            await session.delete(device)
            continue
        if device.online:
            device.online = False
            msg = f"Device offline: {_device_label(device)}"
            await add_event(
                session,
                device_id=device.id,
                event_type="device_offline",
                message=msg,
                severity="low",
            )
            notify_queue.append(
                (
                    "device_offline",
                    msg,
                    "low",
                    {
                        "id": device.id,
                        "ip": device.ip,
                        "mac": device.mac,
                        "hostname": device.hostname,
                        "display_name": device.display_name,
                    },
                )
            )

    await record_presence_samples(
        session, list((await session.execute(select(Device))).scalars().all())
    )
    await session.commit()
    if settings is not None:
        for event_type, message, severity, device_info in notify_queue:
            await notify_event(
                settings,
                event_type=event_type,
                message=message,
                severity=severity,
                device=device_info,
            )
    result = (
        await session.execute(select(Device).order_by(Device.risk_score.desc()))
    ).scalars().all()
    return list(result)


async def _merge_dhcp_into_hosts(
    hosts: list[DiscoveredHost],
    settings: Settings,
) -> list[DiscoveredHost]:
    hints = await collect_dhcp_hints(
        provider=settings.firewall_provider,
        firewall_url=settings.firewall_url,
        firewall_api_key=settings.firewall_api_key,
        verify_tls=settings.firewall_verify_tls,
    )
    if not hints:
        return hosts
    merged: list[DiscoveredHost] = []
    for host in hosts:
        hint = hints.get(host.ip) or {}
        hostname = host.hostname or hint.get("hostname")
        mac = host.mac or hint.get("mac")
        protocols = host.protocols or ""
        parts = [p.strip() for p in protocols.split(",") if p.strip()]
        if hint and "dhcp" not in parts:
            parts.append("dhcp")
        enrichment = host.enrichment
        if hint:
            try:
                import json

                blob = json.loads(enrichment) if enrichment else {"notes": {}, "protocols": parts}
                notes = blob.setdefault("notes", {})
                if hint.get("hostname"):
                    notes["dhcp_hostname"] = hint["hostname"]
                if hint.get("mac"):
                    notes["dhcp_mac"] = hint["mac"]
                blob["protocols"] = parts
                enrichment = json.dumps(blob)
            except Exception:
                enrichment = host.enrichment
        merged.append(
            DiscoveredHost(
                ip=host.ip,
                mac=mac,
                hostname=hostname,
                vendor=host.vendor,
                brand=host.brand,
                model=host.model,
                device_type=host.device_type,
                os_guess=host.os_guess,
                protocols=",".join(parts) if parts else host.protocols,
                enrichment=enrichment,
                source=host.source,
            )
        )
    return merged


async def enrich_devices(session: AsyncSession, settings: Settings) -> int:
    """Fing-like enrichment pass over online devices."""
    devices = (await session.execute(select(Device).where(Device.online.is_(True)))).scalars().all()
    if not devices:
        return 0
    local_ip = settings.local_ip or None
    payload = [(d.ip, d.mac, d.hostname, d.vendor) for d in devices]
    probes = ProbeFlags.from_settings(settings)
    results = await enrich_many(payload, local_ip=local_ip, concurrency=12, probes=probes)
    updated = 0
    for device in devices:
        info = results.get(device.ip)
        if not info:
            continue
        changed = False
        if info.hostname and info.hostname != device.hostname:
            device.hostname = info.hostname
            changed = True
        if info.vendor and not device.vendor:
            device.vendor = info.vendor
            changed = True
        if info.brand and (not device.brand or device.brand != info.brand):
            device.brand = info.brand
            changed = True
        if info.model and not device.model:
            device.model = info.model
            changed = True
        if info.device_type and (not device.device_type or device.device_type == "unknown"):
            device.device_type = info.device_type
            changed = True
        if info.os_guess and not device.os_guess:
            device.os_guess = info.os_guess
            changed = True
        proto = ",".join(info.protocols) if info.protocols else None
        if proto and proto != device.protocols:
            device.protocols = proto
            changed = True
        blob = enrichment_to_json(info)
        if blob != device.enrichment:
            device.enrichment = blob
            changed = True
        # Auto-trust the scanning laptop
        if device.hostname == "this-laptop" or (local_ip and device.ip == local_ip):
            device.is_known = True
            device.device_type = device.device_type or "laptop"
        # Gateway heuristic
        if device.ip.endswith(".1") or device.ip.endswith(".254"):
            device.device_type = device.device_type if device.device_type not in {None, "unknown"} else "router"
            device.is_known = True
        if changed:
            updated += 1
    await session.commit()
    return updated


async def upsert_discovery(session: AsyncSession, settings: Settings) -> list[Device]:
    if not await scanning_allowed(session, settings):
        raise PermissionError("Own-network consent required before scanning")

    consent = await get_or_create_consent(session)
    # Prefer settings subnet (auto-injected) over stale consent demo scope.
    if settings.subnet:
        consent.subnet_scope = normalize_subnets(settings.subnet)
        await session.commit()
    subnet = resolve_subnet(consent, settings)
    subnets = subnet_list(subnet)
    run = await begin_scan_run(
        session, scan_type="discovery", source="agent-discovery", subnet=subnet
    )
    try:
        discovered = await discover_devices_multi(
            subnets,
            allow_demo_fallback=settings.force_demo,
            force_demo=settings.force_demo,
            skip_sweep=settings.skip_sweep,
        )
        router_hosts = await fetch_router_hosts(settings)
        discovered = merge_host_lists(discovered, router_hosts)
        discovered = await _merge_dhcp_into_hosts(discovered, settings)
        discovered = [h for h in discovered if ip_in_subnets(h.ip, subnet)]
        devices = await _apply_discovered_hosts(
            session, discovered, subnet=subnet, replace=False, settings=settings
        )
        await enrich_devices(session, settings)
        await record_scan_success(
            session,
            source="agent-discovery",
            count=len(devices),
            subnet=subnet,
        )
        online = sum(1 for d in devices if d.online)
        await finish_scan_run(
            session,
            run,
            status="success",
            device_count=len(devices),
            detail={
                "online": online,
                "discovered_hosts": len(discovered),
                "subnets": subnets,
                "source": "agent-discovery",
            },
        )
        return list(
            (await session.execute(select(Device).order_by(Device.risk_score.desc()))).scalars().all()
        )
    except Exception as exc:
        await finish_scan_run(
            session, run, status="error", error_message=str(exc), detail={"source": "agent-discovery"}
        )
        raise


async def ingest_hosts(
    session: AsyncSession,
    settings: Settings,
    *,
    hosts: list[DiscoveredHost],
    subnet: str | None,
    replace: bool = True,
) -> list[Device]:
    if not await scanning_allowed(session, settings):
        raise PermissionError("Own-network consent required before scanning")

    consent = await get_or_create_consent(session)
    if subnet:
        resolved = normalize_subnets(subnet)
        consent.subnet_scope = resolved
        await session.commit()
        # Explicit ingest subnet wins over env NETSCANNER_SUBNET (CI demo scope).
    else:
        resolved = resolve_subnet(consent, settings)
    run = await begin_scan_run(
        session, scan_type="ingest", source="host-discover", subnet=resolved
    )
    try:
        router_hosts = await fetch_router_hosts(settings)
        hosts = merge_host_lists(hosts, router_hosts)
        hosts = await _merge_dhcp_into_hosts(hosts, settings)
        hosts = [h for h in hosts if ip_in_subnets(h.ip, resolved)]
        devices = await _apply_discovered_hosts(
            session, hosts, subnet=resolved, replace=replace, settings=settings
        )
        await enrich_devices(session, settings)
        online = len([d for d in devices if d.online])
        await record_scan_success(
            session,
            source="host-discover",
            count=online,
            subnet=resolved,
        )
        await finish_scan_run(
            session,
            run,
            status="success",
            device_count=len(devices),
            detail={
                "online": online,
                "ingested_hosts": len(hosts),
                "replace": replace,
                "subnets": subnet_list(resolved),
            },
        )
        return list(
            (await session.execute(select(Device).order_by(Device.risk_score.desc()))).scalars().all()
        )
    except Exception as exc:
        await finish_scan_run(
            session, run, status="error", error_message=str(exc), detail={"source": "host-discover"}
        )
        raise


async def run_exposure_scan(session: AsyncSession, settings: Settings) -> list[Exposure]:
    if not await scanning_allowed(session, settings):
        raise PermissionError("Own-network consent required before scanning")

    consent = await get_or_create_consent(session)
    subnet = resolve_subnet(consent, settings)
    devices = (await session.execute(select(Device).where(Device.online.is_(True)))).scalars().all()
    ips = [d.ip for d in devices]
    device_by_ip = {d.ip: d for d in devices}
    run = await begin_scan_run(
        session, scan_type="exposure", source="agent-exposure", subnet=subnet
    )

    try:
        opens = await inventory_hosts(
            ips,
            subnet=subnet,
            timeout=settings.exposure_timeout_sec,
            concurrency=settings.exposure_concurrency,
        )
    except Exception as exc:
        await finish_scan_run(
            session, run, status="error", error_message=str(exc), detail={"targets": len(ips)}
        )
        raise

    now = datetime.utcnow()
    touched: set[tuple[int, int]] = set()
    new_ports = 0

    for item in opens:
        device = device_by_ip.get(item.ip)
        if not device:
            continue
        existing = (
            await session.execute(
                select(Exposure).where(
                    Exposure.device_id == device.id,
                    Exposure.port == item.port,
                    Exposure.protocol == item.protocol,
                )
            )
        ).scalar_one_or_none()
        profile = item.profile
        if existing is None:
            exposure = Exposure(
                device_id=device.id,
                port=item.port,
                protocol=item.protocol,
                service_name=profile.service_name,
                severity=profile.severity,
                expected=profile.expected_on_home_lan,
                hardening_hint=profile.hardening_hint,
                first_seen=now,
                last_seen=now,
                open=True,
            )
            session.add(exposure)
            await session.flush()
            new_ports += 1
            await add_event(
                session,
                device_id=device.id,
                event_type="exposure_new",
                message=f"New open port {item.port}/{item.protocol} ({profile.service_name}) on {device.ip}",
                severity=profile.severity,
            )
            if profile.severity in {"medium", "high", "critical"} and not device.is_trusted:
                title, detail, sev, action = finding_for_exposure(
                    device.hostname,
                    device.ip,
                    item.port,
                    profile.service_name,
                    profile.hardening_hint,
                    profile.severity,
                )
                session.add(
                    Finding(
                        device_id=device.id,
                        title=title,
                        detail=detail,
                        severity=sev,
                        recommended_action=action,
                        status="open",
                    )
                )
        else:
            was_closed = not existing.open
            existing.open = True
            existing.last_seen = now
            existing.severity = profile.severity
            existing.hardening_hint = profile.hardening_hint
            existing.service_name = profile.service_name
            if was_closed:
                await add_event(
                    session,
                    device_id=device.id,
                    event_type="exposure_reopened",
                    message=f"Port {item.port} reopened on {device.ip}",
                    severity=profile.severity,
                )
        touched.add((device.id, item.port))

    # Close exposures not seen this run
    all_exposures = (await session.execute(select(Exposure).where(Exposure.open.is_(True)))).scalars().all()
    for exposure in all_exposures:
        if (exposure.device_id, exposure.port) not in touched:
            exposure.open = False
            await add_event(
                session,
                device_id=exposure.device_id,
                event_type="exposure_closed",
                message=f"Port {exposure.port} no longer open",
                severity="info",
            )

    # Rescore devices
    devices = (
        await session.execute(select(Device).options(selectinload(Device.exposures)))
    ).scalars().all()
    for device in devices:
        sevs = [e.severity for e in device.exposures if e.open]
        device.risk_score = score_device(
            is_trusted=device.is_trusted,
            is_known=device.is_known,
            severities=sevs,
        )

    await session.commit()
    open_rows = list(
        (await session.execute(select(Exposure).where(Exposure.open.is_(True)))).scalars().all()
    )
    await finish_scan_run(
        session,
        run,
        status="success",
        device_count=len(devices),
        detail={
            "open_ports": len(open_rows),
            "new_ports": new_ports,
            "targets": len(ips),
        },
    )
    return open_rows


async def run_monitor_pass(session: AsyncSession, settings: Settings) -> None:
    """Lightweight pass: refresh discovery + mark stale devices."""
    try:
        await upsert_discovery(session, settings)
    except PermissionError:
        return
    cutoff = datetime.utcnow() - timedelta(days=settings.history_days)
    presence_cutoff = datetime.utcnow() - timedelta(days=settings.presence_days)
    await session.execute(delete(DeviceEvent).where(DeviceEvent.created_at < cutoff))
    await session.execute(delete(PresenceSample).where(PresenceSample.bucket_hour < presence_cutoff))
    await session.execute(delete(ScanRun).where(ScanRun.started_at < cutoff))
    await session.commit()


async def overview(session: AsyncSession, settings: Settings) -> dict:
    consent = await get_or_create_consent(session)
    devices = (await session.execute(select(Device))).scalars().all()
    findings = (
        await session.execute(select(Finding).where(Finding.status == "open"))
    ).scalars().all()
    exposures = (
        await session.execute(
            select(Exposure).where(
                Exposure.open.is_(True),
                Exposure.severity.in_(["high", "critical"]),
            )
        )
    ).scalars().all()
    scan = await get_or_create_scan_state(session)
    raw_scope = consent.subnet_scope or settings.subnet or detect_default_subnet()
    try:
        scope = normalize_subnets(raw_scope) if raw_scope else None
        scopes = subnet_list(scope) if scope else []
    except ValueError:
        scope = raw_scope
        scopes = [raw_scope] if raw_scope else []
    return {
        "device_count": len(devices),
        "online_count": sum(1 for d in devices if d.online),
        "unknown_count": sum(1 for d in devices if not d.is_known),
        "open_findings": len(findings),
        "high_risk_exposures": len(exposures),
        "subnet": scope,
        "subnets": scopes,
        "local_ip": settings.local_ip or None,
        "scan_mode": "demo" if settings.force_demo else "live",
        "scanning_enabled": bool(consent.own_network_confirmed or settings.own_network_confirmed),
        "firewall_provider": settings.firewall_provider,
        "last_scan_at": scan.last_scan_at.isoformat() + "Z" if scan.last_scan_at else None,
        "last_scan_source": scan.last_scan_source,
        "last_scan_count": scan.last_scan_count,
        "last_scan_subnet": scan.last_scan_subnet,
        "wifi_ssid": settings.wifi_ssid or None,
        "discovery_interval_sec": int(settings.discovery_interval_sec),
        "probes_enabled": sum(
            1
            for name in (
                "probe_dns",
                "probe_netbios",
                "probe_http",
                "probe_ssdp",
                "probe_mdns",
                "probe_snmp",
                "probe_smb",
            )
            if getattr(settings, name, True)
        ),
        "probes_total": 7,
    }


async def record_firewall_action(
    session: AsyncSession,
    *,
    device_id: int | None,
    action: str,
    target: str,
    status: str,
    provider_response: str | None,
    confirmed: bool,
) -> FirewallAction:
    row = FirewallAction(
        device_id=device_id,
        action=action,
        target=target,
        status=status,
        provider_response=provider_response,
        confirmed_at=datetime.utcnow() if confirmed else None,
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row
