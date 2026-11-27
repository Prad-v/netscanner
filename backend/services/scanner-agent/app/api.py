from datetime import datetime, timedelta
import csv
import io
import json

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import services
from app.auth import require_admin, require_token
from app.config import Settings
from app.db import get_session
from app.discovery import DiscoveredHost
from app.firewall.factory import get_firewall_provider
from app import household
from app.models import Device, DeviceEvent, Exposure, Finding, FirewallAction, PushToken, utcnow
from app.network_scope import is_private_ip, normalize_subnets, subnet_list
from app.report import build_health_report
from app.roster_sync import export_roster, import_roster
from app.runtime_settings import (
    get_or_create_app_settings,
    load_runtime_settings,
    row_to_public_dict,
    update_app_settings,
)
from app.schemas import (
    AppSettingsOut,
    AppSettingsSaveOut,
    AppSettingsUpdate,
    ConsentRequest,
    ConsentResponse,
    DeviceDetailOut,
    DeviceOut,
    DeviceUpdate,
    DispositionOut,
    DispositionRequest,
    EventOut,
    ExposureOut,
    FindingOut,
    FindingUpdate,
    FirewallActionOut,
    FirewallActionRequest,
    HealthReportOut,
    HouseholdUserCreate,
    HouseholdUserOut,
    HouseholdUserUpdate,
    IdsBaselineOut,
    IdsSignalOut,
    IdsStatusOut,
    IngestHostsRequest,
    IngestHostsResponse,
    MacHistoryOut,
    OverviewOut,
    PresencePointOut,
    PushRegisterOut,
    PushRegisterRequest,
    ScanRunOut,
    ScanTriggerOut,
    SyncExportOut,
    SyncImportOut,
    SyncImportRequest,
    TimelineItemOut,
    ToolResultOut,
    WifiCheckOut,
    WifiChecklistOut,
    WifiSignalPointOut,
    WifiStatusOut,
    AccessPointOut,
)
from app.identity import list_mac_history
from app.wan_health import latest_wan, sample_wan
from app.wifi_security import build_wifi_checklist
from app.wireless import (
    access_point_to_dict,
    apply_live_status_to_settings,
    resolve_wifi_status,
    signal_timeline,
    sync_access_points,
)
from app.tools import ping_host, traceroute_host, wake_on_lan

router = APIRouter(prefix="/api/v1", dependencies=[Depends(require_token)])


async def runtime_settings(session: AsyncSession = Depends(get_session)) -> Settings:
    return await load_runtime_settings(session)


@router.get("/health-auth")
async def health_auth() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/overview", response_model=OverviewOut)
async def get_overview(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> OverviewOut:
    data = await services.overview_with_wan(session, settings)
    return OverviewOut(**data)


@router.get("/settings", response_model=AppSettingsOut)
async def get_settings_api(session: AsyncSession = Depends(get_session)) -> AppSettingsOut:
    await load_runtime_settings(session)
    row = await get_or_create_app_settings(session)
    data = row_to_public_dict(row, mask_secrets=True)
    try:
        data["subnet"] = normalize_subnets(data.get("subnet") or "") if data.get("subnet") else ""
        data["subnets"] = subnet_list(data["subnet"]) if data["subnet"] else []
    except ValueError:
        data["subnets"] = []
    return AppSettingsOut(**data)


@router.put("/settings", response_model=AppSettingsSaveOut)
async def put_settings_api(
    body: AppSettingsUpdate,
    session: AsyncSession = Depends(get_session),
    _admin: dict = Depends(require_admin),
) -> AppSettingsSaveOut:
    patch = body.model_dump(exclude_unset=True)
    if "subnet" in patch and patch["subnet"]:
        try:
            patch["subnet"] = normalize_subnets(patch["subnet"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    # Empty string for secrets means "leave unchanged"
    for secret_key in ("firewall_api_key", "webhook_secret", "sync_passphrase"):
        if patch.get(secret_key) == "":
            patch.pop(secret_key)

    row, restart_needed = await update_app_settings(session, patch)
    get_firewall_provider.cache_clear()

    # Keep consent table in sync with settings toggles.
    if "own_network_confirmed" in patch or "subnet" in patch:
        settings = await load_runtime_settings(session)
        await services.set_consent(
            session,
            confirmed=bool(row.own_network_confirmed),
            subnet_scope=row.subnet or None,
            settings=settings,
        )

    msg = "Settings saved to SQLite"
    if restart_needed:
        msg += f" (restart required for: {', '.join(restart_needed)})"
    data = row_to_public_dict(row, mask_secrets=True)
    try:
        data["subnet"] = normalize_subnets(data.get("subnet") or "") if data.get("subnet") else ""
        data["subnets"] = subnet_list(data["subnet"]) if data["subnet"] else []
    except ValueError:
        data["subnets"] = []
    return AppSettingsSaveOut(
        settings=AppSettingsOut(**data),
        restart_required=restart_needed,
        message=msg,
    )


@router.get("/scans", response_model=list[ScanRunOut])
async def list_scans(
    limit: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
) -> list[ScanRunOut]:
    rows = await services.list_scan_runs(session, limit=limit)
    return [ScanRunOut.model_validate(r) for r in rows]


@router.get("/consent", response_model=ConsentResponse)
async def get_consent(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> ConsentResponse:
    row = await services.get_or_create_consent(session)
    return ConsentResponse(
        own_network_confirmed=row.own_network_confirmed,
        confirmed_at=row.confirmed_at,
        subnet_scope=row.subnet_scope,
        scanning_enabled=bool(row.own_network_confirmed or settings.own_network_confirmed),
    )


@router.post("/consent", response_model=ConsentResponse)
async def post_consent(
    body: ConsentRequest,
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> ConsentResponse:
    try:
        row = await services.set_consent(
            session,
            confirmed=body.own_network_confirmed,
            subnet_scope=body.subnet_scope,
            settings=settings,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    # Mirror consent into persistent app_settings so Settings page stays in sync.
    await update_app_settings(
        session,
        {
            "own_network_confirmed": row.own_network_confirmed,
            "subnet": row.subnet_scope or "",
        },
    )
    settings = await load_runtime_settings(session)
    return ConsentResponse(
        own_network_confirmed=row.own_network_confirmed,
        confirmed_at=row.confirmed_at,
        subnet_scope=row.subnet_scope,
        scanning_enabled=bool(row.own_network_confirmed or settings.own_network_confirmed),
    )


@router.get("/devices", response_model=list[DeviceOut])
async def list_devices(session: AsyncSession = Depends(get_session)) -> list[DeviceOut]:
    rows = (await session.execute(select(Device).order_by(Device.risk_score.desc()))).scalars().all()
    return [DeviceOut(**services.device_to_out_dict(r)) for r in rows]


@router.get("/devices/{device_id}", response_model=DeviceOut)
async def get_device(device_id: int, session: AsyncSession = Depends(get_session)) -> DeviceOut:
    row = await session.get(Device, device_id)
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    return DeviceOut(**services.device_to_out_dict(row))


@router.get("/devices/{device_id}/detail", response_model=DeviceDetailOut)
async def get_device_detail(
    device_id: int,
    days: int = Query(default=7, ge=1, le=90),
    session: AsyncSession = Depends(get_session),
) -> DeviceDetailOut:
    row = await session.get(Device, device_id)
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    exposures = (
        await session.execute(select(Exposure).where(Exposure.device_id == device_id).order_by(Exposure.port))
    ).scalars().all()
    events = (
        await session.execute(
            select(DeviceEvent)
            .where(DeviceEvent.device_id == device_id)
            .order_by(DeviceEvent.created_at.desc())
            .limit(25)
        )
    ).scalars().all()
    enrichment_json = None
    if row.enrichment:
        try:
            enrichment_json = json.loads(row.enrichment)
        except json.JSONDecodeError:
            enrichment_json = None
    presence = await services.presence_timeline(session, device_id, days=days)
    history = await list_mac_history(session, device_id)
    base = services.device_to_out_dict(row)
    return DeviceDetailOut(
        **base,
        enrichment=row.enrichment,
        exposures=[ExposureOut.model_validate(e) for e in exposures],
        recent_events=[EventOut.model_validate(e) for e in events],
        enrichment_json=enrichment_json,
        presence=[PresencePointOut(**p) for p in presence],
        mac_history=[MacHistoryOut(**h) for h in history],
    )


@router.get("/devices/{device_id}/presence", response_model=list[PresencePointOut])
async def get_device_presence(
    device_id: int,
    days: int = Query(default=7, ge=1, le=90),
    session: AsyncSession = Depends(get_session),
) -> list[PresencePointOut]:
    row = await session.get(Device, device_id)
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    points = await services.presence_timeline(session, device_id, days=days)
    return [PresencePointOut(**p) for p in points]


@router.get("/wifi/status", response_model=WifiStatusOut)
async def wifi_status(
    settings: Settings = Depends(runtime_settings),
) -> WifiStatusOut:
    status = await resolve_wifi_status(settings)
    return WifiStatusOut(**status.to_dict())


@router.get("/wifi/checklist", response_model=WifiChecklistOut)
async def wifi_checklist(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> WifiChecklistOut:
    wan = await latest_wan(session)
    if wan:
        settings._wan_up_hint = wan.get("wan_up")  # type: ignore[attr-defined]
        settings._dns_ok_hint = wan.get("dns_ok")  # type: ignore[attr-defined]
        settings._wan_latency_hint = wan.get("wan_latency_ms")  # type: ignore[attr-defined]
    status = await resolve_wifi_status(settings)
    apply_live_status_to_settings(settings, status)
    stats = await services.wireless_checklist_stats(session, settings)
    checks = build_wifi_checklist(settings, wifi=status, wireless_stats=stats)
    return WifiChecklistOut(
        ssid=status.ssid or settings.wifi_ssid or None,
        security=status.security,
        bssid=status.bssid,
        channel=status.channel,
        band=status.band,
        source=status.source,
        checks=[WifiCheckOut(**c.__dict__) for c in checks],
    )


@router.get("/wifi/access-points", response_model=list[AccessPointOut])
async def wifi_access_points(
    refresh: bool = Query(default=False),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> list[AccessPointOut]:
    if refresh:
        rows = await sync_access_points(session, settings)
    else:
        from app.models import AccessPoint

        rows = list(
            (await session.execute(select(AccessPoint).order_by(AccessPoint.name))).scalars().all()
        )
        if not rows:
            rows = await sync_access_points(session, settings)
    return [AccessPointOut(**access_point_to_dict(r)) for r in rows]


@router.get("/devices/{device_id}/signal", response_model=list[WifiSignalPointOut])
async def get_device_signal(
    device_id: int,
    hours: int = Query(default=48, ge=1, le=168),
    session: AsyncSession = Depends(get_session),
) -> list[WifiSignalPointOut]:
    row = await session.get(Device, device_id)
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    points = await signal_timeline(session, device_id, hours=hours)
    return [WifiSignalPointOut(**p) for p in points]


@router.post("/scans/enrich", response_model=ScanTriggerOut)
async def trigger_enrich(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> ScanTriggerOut:
    try:
        updated = await services.enrich_devices(session, settings)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return ScanTriggerOut(started=True, message=f"Enrichment updated {updated} device(s)")


@router.patch("/devices/{device_id}", response_model=DeviceOut)
async def patch_device(
    device_id: int,
    body: DeviceUpdate,
    session: AsyncSession = Depends(get_session),
    _admin: dict = Depends(require_admin),
) -> DeviceOut:
    row = await session.get(Device, device_id)
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    data = body.model_dump(exclude_unset=True)
    for key, value in data.items():
        setattr(row, key, value)
    await session.commit()
    await session.refresh(row)
    return DeviceOut(**services.device_to_out_dict(row))


@router.post("/devices/{device_id}/disposition", response_model=DispositionOut)
async def device_disposition(
    device_id: int,
    body: DispositionRequest,
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
    _admin: dict = Depends(require_admin),
) -> DispositionOut:
    try:
        result = await services.apply_disposition(
            session,
            settings,
            device_id=device_id,
            action=body.action,
            confirm=body.confirm,
            reason=body.reason,
            unmute=body.unmute,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return DispositionOut(
        device=DeviceOut(**services.device_to_out_dict(result["device"])),
        action=result["action"],
        firewall_status=result.get("firewall_status"),
        message=result["message"],
    )


@router.get("/devices/{device_id}/exposures", response_model=list[ExposureOut])
async def device_exposures(device_id: int, session: AsyncSession = Depends(get_session)) -> list[ExposureOut]:
    rows = (
        await session.execute(select(Exposure).where(Exposure.device_id == device_id).order_by(Exposure.port))
    ).scalars().all()
    return [ExposureOut.model_validate(r) for r in rows]


@router.get("/exposures", response_model=list[ExposureOut])
async def list_exposures(session: AsyncSession = Depends(get_session)) -> list[ExposureOut]:
    rows = (
        await session.execute(select(Exposure).where(Exposure.open.is_(True)).order_by(Exposure.severity.desc()))
    ).scalars().all()
    return [ExposureOut.model_validate(r) for r in rows]


@router.get("/findings", response_model=list[FindingOut])
async def list_findings(session: AsyncSession = Depends(get_session)) -> list[FindingOut]:
    rows = (
        await session.execute(select(Finding).order_by(Finding.created_at.desc()))
    ).scalars().all()
    return [FindingOut.model_validate(r) for r in rows]


@router.patch("/findings/{finding_id}", response_model=FindingOut)
async def patch_finding(
    finding_id: int,
    body: FindingUpdate,
    session: AsyncSession = Depends(get_session),
) -> FindingOut:
    row = await session.get(Finding, finding_id)
    if not row:
        raise HTTPException(status_code=404, detail="Finding not found")
    row.status = body.status
    row.updated_at = datetime.utcnow()
    await session.commit()
    await session.refresh(row)
    return FindingOut.model_validate(row)


@router.get("/events", response_model=list[EventOut])
async def list_events(limit: int = 100, session: AsyncSession = Depends(get_session)) -> list[EventOut]:
    rows = (
        await session.execute(
            select(DeviceEvent).order_by(DeviceEvent.created_at.desc()).limit(min(limit, 500))
        )
    ).scalars().all()
    return [EventOut.model_validate(r) for r in rows]


@router.post("/scans/discovery", response_model=ScanTriggerOut)
async def trigger_discovery(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> ScanTriggerOut:
    try:
        devices = await services.upsert_discovery(session, settings)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ScanTriggerOut(started=True, message=f"Discovery complete: {len(devices)} devices")


@router.post("/ingest/hosts", response_model=IngestHostsResponse)
async def ingest_hosts(
    body: IngestHostsRequest,
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> IngestHostsResponse:
    """Accept host-side ARP/ping results (Fing-style) from make local."""
    discovered = [
        DiscoveredHost(
            ip=h.ip,
            mac=h.mac or "",
            hostname=h.hostname,
            vendor=h.vendor,
            brand=h.brand,
            model=h.model,
            device_type=h.device_type,
            os_guess=h.os_guess,
            protocols=h.protocols,
            enrichment=h.enrichment,
            source=h.source,
        )
        for h in body.hosts
    ]
    try:
        devices = await services.ingest_hosts(
            session,
            settings,
            hosts=discovered,
            subnet=body.subnet,
            replace=body.replace,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    subnet = body.subnet or settings.subnet or "unknown"
    online = sum(1 for d in devices if d.online)
    return IngestHostsResponse(
        upserted=online,
        subnet=subnet,
        message=f"Ingested live discovery: {online} devices on {subnet}",
    )


@router.post("/scans/exposure", response_model=ScanTriggerOut)
async def trigger_exposure(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> ScanTriggerOut:
    try:
        exposures = await services.run_exposure_scan(session, settings)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ScanTriggerOut(started=True, message=f"Exposure inventory complete: {len(exposures)} open ports")


@router.post("/firewall/actions", response_model=FirewallActionOut)
async def firewall_action(
    body: FirewallActionRequest,
    session: AsyncSession = Depends(get_session),
    _admin: dict = Depends(require_admin),
) -> FirewallActionOut:
    provider = get_firewall_provider()
    if not body.confirm:
        row = await services.record_firewall_action(
            session,
            device_id=body.device_id,
            action=body.action,
            target=body.target,
            status="proposed",
            provider_response="Awaiting confirm=true",
            confirmed=False,
        )
        return FirewallActionOut.model_validate(row)

    if body.action == "block_ip":
        result = await provider.block_ip(body.target, body.reason)
    elif body.action == "unblock_ip":
        result = await provider.unblock_ip(body.target)
    elif body.action == "quarantine_mac":
        result = await provider.quarantine_mac(body.target, body.reason)
    elif body.action == "unquarantine_mac":
        result = await provider.unquarantine_mac(body.target)
    elif body.action == "pause_mac":
        result = await provider.pause_mac(body.target, body.reason)
    elif body.action == "unpause_mac":
        result = await provider.unpause_mac(body.target)
    else:
        raise HTTPException(status_code=400, detail="Unsupported action")

    status = "applied" if result.ok else "failed"
    row = await services.record_firewall_action(
        session,
        device_id=body.device_id,
        action=body.action,
        target=body.target,
        status=status,
        provider_response=result.message,
        confirmed=True,
    )
    if result.ok and body.device_id:
        # Mark related open findings blocked
        findings = (
            await session.execute(
                select(Finding).where(Finding.device_id == body.device_id, Finding.status == "open")
            )
        ).scalars().all()
        for finding in findings:
            finding.status = "blocked"
            finding.updated_at = datetime.utcnow()
        await session.commit()

    if not result.ok:
        raise HTTPException(status_code=502, detail=result.message)
    return FirewallActionOut.model_validate(row)


@router.get("/firewall/actions", response_model=list[FirewallActionOut])
async def list_firewall_actions(session: AsyncSession = Depends(get_session)) -> list[FirewallActionOut]:
    rows = (
        await session.execute(select(FirewallAction).order_by(FirewallAction.created_at.desc()))
    ).scalars().all()
    return [FirewallActionOut.model_validate(r) for r in rows]


@router.post("/devices/{device_id}/tools/ping", response_model=ToolResultOut)
async def tool_ping(device_id: int, session: AsyncSession = Depends(get_session)) -> ToolResultOut:
    row = await session.get(Device, device_id)
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    if not is_private_ip(row.ip):
        raise HTTPException(status_code=400, detail="Refusing non-private target")
    result = await ping_host(row.ip)
    await services.add_event(
        session,
        device_id=row.id,
        event_type="tool_ping",
        message=result.summary,
        severity="info" if result.ok else "low",
    )
    await session.commit()
    return ToolResultOut(**result.__dict__)


@router.post("/devices/{device_id}/tools/traceroute", response_model=ToolResultOut)
async def tool_traceroute(device_id: int, session: AsyncSession = Depends(get_session)) -> ToolResultOut:
    row = await session.get(Device, device_id)
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    if not is_private_ip(row.ip):
        raise HTTPException(status_code=400, detail="Refusing non-private target")
    result = await traceroute_host(row.ip)
    await services.add_event(
        session,
        device_id=row.id,
        event_type="tool_traceroute",
        message=result.summary,
        severity="info",
    )
    await session.commit()
    return ToolResultOut(**result.__dict__)


@router.post("/devices/{device_id}/tools/wol", response_model=ToolResultOut)
async def tool_wol(device_id: int, session: AsyncSession = Depends(get_session)) -> ToolResultOut:
    row = await session.get(Device, device_id)
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    if row.mac.startswith("02:00:00"):
        raise HTTPException(status_code=400, detail="No real MAC available for Wake-on-LAN")
    # Directed subnet broadcast improves delivery on home LANs.
    parts = row.ip.split(".")
    broadcast = ".".join(parts[:3] + ["255"]) if len(parts) == 4 else "255.255.255.255"
    result = await wake_on_lan(row.mac, broadcast=broadcast)
    await services.add_event(
        session,
        device_id=row.id,
        event_type="tool_wol",
        message=result.summary,
        severity="info" if result.ok else "low",
    )
    await session.commit()
    return ToolResultOut(**result.__dict__)


@router.get("/export/devices")
async def export_devices(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    session: AsyncSession = Depends(get_session),
):
    rows = (
        await session.execute(select(Device).order_by(Device.ip.asc()))
    ).scalars().all()
    if format == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf,
            fieldnames=[
                "id",
                "ip",
                "mac",
                "hostname",
                "display_name",
                "owner",
                "vendor",
                "brand",
                "model",
                "device_type",
                "os_guess",
                "protocols",
                "online",
                "stable_id",
                "is_known",
                "is_trusted",
                "alert_muted",
                "identity_confidence",
                "risk_score",
                "first_seen",
                "last_seen",
                "ssid",
                "ap",
                "link",
                "signal",
            ],
        )
        writer.writeheader()
        for d in rows:
            notes = {}
            if d.enrichment:
                try:
                    notes = (json.loads(d.enrichment) or {}).get("notes") or {}
                except json.JSONDecodeError:
                    notes = {}
            writer.writerow(
                {
                    "id": d.id,
                    "ip": d.ip,
                    "mac": d.mac,
                    "hostname": d.hostname or "",
                    "display_name": d.display_name or "",
                    "owner": d.owner or "",
                    "vendor": d.vendor or "",
                    "brand": d.brand or "",
                    "model": d.model or "",
                    "device_type": d.device_type or "",
                    "os_guess": d.os_guess or "",
                    "protocols": d.protocols or "",
                    "online": d.online,
                    "stable_id": d.stable_id or "",
                    "is_known": d.is_known,
                    "is_trusted": d.is_trusted,
                    "alert_muted": bool(getattr(d, "alert_muted", False)),
                    "identity_confidence": getattr(d, "identity_confidence", 1.0),
                    "risk_score": d.risk_score,
                    "first_seen": d.first_seen.isoformat() if d.first_seen else "",
                    "last_seen": d.last_seen.isoformat() if d.last_seen else "",
                    "ssid": notes.get("ssid", ""),
                    "ap": notes.get("ap", ""),
                    "link": notes.get("link", ""),
                    "signal": notes.get("signal", ""),
                }
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=netscanner-devices.csv"},
        )

    payload = [DeviceOut(**services.device_to_out_dict(d)).model_dump(mode="json") for d in rows]
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=netscanner-devices.json"},
    )


@router.post("/push/register", response_model=PushRegisterOut)
async def push_register(
    body: PushRegisterRequest,
    session: AsyncSession = Depends(get_session),
) -> PushRegisterOut:
    existing = (
        await session.execute(
            select(PushToken).where(PushToken.platform == body.platform, PushToken.token == body.token)
        )
    ).scalar_one_or_none()
    if existing:
        existing.label = body.label or existing.label
        existing.last_seen = utcnow()
        await session.commit()
        await session.refresh(existing)
        return PushRegisterOut(
            id=existing.id, platform=existing.platform, label=existing.label, message="updated"
        )
    row = PushToken(platform=body.platform, token=body.token, label=body.label, created_at=utcnow(), last_seen=utcnow())
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return PushRegisterOut(id=row.id, platform=row.platform, label=row.label, message="registered")


@router.get("/reports/health", response_model=HealthReportOut)
async def health_report(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> HealthReportOut:
    report = await build_health_report(session, settings)
    return HealthReportOut(**report)


@router.post("/reports/health/notify", response_model=HealthReportOut)
async def health_report_notify(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
    _admin: dict = Depends(require_admin),
) -> HealthReportOut:
    from app.notify import notify_event

    report = await build_health_report(session, settings)
    await notify_event(
        settings,
        event_type="health_report",
        message=report["summary"],
        severity="info",
        device={"markdown": report["markdown"]},
        force=True,
    )
    return HealthReportOut(**report)


@router.get("/timeline", response_model=list[TimelineItemOut])
async def timeline(
    days: int = Query(default=7, ge=1, le=90),
    device_id: int | None = None,
    limit: int = Query(default=200, ge=1, le=500),
    session: AsyncSession = Depends(get_session),
) -> list[TimelineItemOut]:
    since = datetime.utcnow() - timedelta(days=days)
    items = await services.investigation_timeline(
        session, since=since, device_id=device_id, limit=limit
    )
    return [TimelineItemOut(**i) for i in items]


@router.post("/wan/sample")
async def wan_sample_now(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
    _admin: dict = Depends(require_admin),
) -> dict:
    row = await sample_wan(session, settings)
    return {
        "wan_up": row.wan_up,
        "dns_ok": row.dns_ok,
        "wan_latency_ms": row.latency_ms,
        "detail": row.detail,
    }


@router.get("/ids/status", response_model=IdsStatusOut)
async def ids_status(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
) -> IdsStatusOut:
    from app.ids import run_ids_checks

    result = await run_ids_checks(session, settings)
    return IdsStatusOut(
        signals=[IdsSignalOut(**s) for s in result.get("signals") or []],
        arp_neighbors=int(result.get("arp_neighbors") or 0),
        baselines_captured=int(result.get("baselines_captured") or 0),
        high_anomaly_devices=int(result.get("high_anomaly_devices") or 0),
    )


@router.post("/ids/baseline", response_model=IdsBaselineOut)
async def ids_capture_baselines(
    session: AsyncSession = Depends(get_session),
    _admin: dict = Depends(require_admin),
) -> IdsBaselineOut:
    from app.ids import capture_baselines_for_trusted

    n = await capture_baselines_for_trusted(session)
    return IdsBaselineOut(captured=n, message=f"Captured baselines for {n} trusted device(s)")


@router.get("/users", response_model=list[HouseholdUserOut])
async def users_list(
    session: AsyncSession = Depends(get_session),
    _admin: dict = Depends(require_admin),
) -> list[HouseholdUserOut]:
    rows = await household.list_users(session)
    return [HouseholdUserOut.model_validate(r) for r in rows]


@router.post("/users", response_model=HouseholdUserOut)
async def users_create(
    body: HouseholdUserCreate,
    session: AsyncSession = Depends(get_session),
    _admin: dict = Depends(require_admin),
) -> HouseholdUserOut:
    try:
        row = await household.create_user(
            session, username=body.username, password=body.password, role=body.role
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return HouseholdUserOut.model_validate(row)


@router.patch("/users/{user_id}", response_model=HouseholdUserOut)
async def users_update(
    user_id: int,
    body: HouseholdUserUpdate,
    session: AsyncSession = Depends(get_session),
    _admin: dict = Depends(require_admin),
) -> HouseholdUserOut:
    try:
        row = await household.update_user(
            session, user_id, password=body.password, role=body.role
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return HouseholdUserOut.model_validate(row)


@router.delete("/users/{user_id}")
async def users_delete(
    user_id: int,
    session: AsyncSession = Depends(get_session),
    _admin: dict = Depends(require_admin),
) -> dict:
    try:
        await household.delete_user(session, user_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"deleted": True}


@router.get("/sync/export", response_model=SyncExportOut)
async def sync_export(
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
    _admin: dict = Depends(require_admin),
) -> SyncExportOut:
    try:
        data = await export_roster(session, settings)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return SyncExportOut(**data)


@router.post("/sync/import", response_model=SyncImportOut)
async def sync_import(
    body: SyncImportRequest,
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(runtime_settings),
    _admin: dict = Depends(require_admin),
) -> SyncImportOut:
    try:
        data = await import_roster(
            session,
            settings,
            ciphertext=body.ciphertext,
            salt=body.salt,
            passphrase=body.passphrase,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return SyncImportOut(**data)
