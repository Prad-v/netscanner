from datetime import datetime
import csv
import io
import json

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import services
from app.auth import require_token
from app.config import Settings
from app.db import get_session
from app.discovery import DiscoveredHost
from app.firewall.factory import get_firewall_provider
from app.models import Device, DeviceEvent, Exposure, Finding, FirewallAction
from app.network_scope import is_private_ip, normalize_subnets, subnet_list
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
    EventOut,
    ExposureOut,
    FindingOut,
    FindingUpdate,
    FirewallActionOut,
    FirewallActionRequest,
    IngestHostsRequest,
    IngestHostsResponse,
    OverviewOut,
    PresencePointOut,
    ScanRunOut,
    ScanTriggerOut,
    ToolResultOut,
    WifiCheckOut,
    WifiChecklistOut,
)
from app.wifi_security import build_wifi_checklist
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
    data = await services.overview(session, settings)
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
) -> AppSettingsSaveOut:
    patch = body.model_dump(exclude_unset=True)
    if "subnet" in patch and patch["subnet"]:
        try:
            patch["subnet"] = normalize_subnets(patch["subnet"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    # Empty string for firewall_api_key means "leave unchanged"
    if patch.get("firewall_api_key") == "":
        patch.pop("firewall_api_key")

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
    return [DeviceOut.model_validate(r) for r in rows]


@router.get("/devices/{device_id}", response_model=DeviceOut)
async def get_device(device_id: int, session: AsyncSession = Depends(get_session)) -> DeviceOut:
    row = await session.get(Device, device_id)
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    return DeviceOut.model_validate(row)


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
    base = DeviceOut.model_validate(row).model_dump()
    return DeviceDetailOut(
        **base,
        enrichment=row.enrichment,
        exposures=[ExposureOut.model_validate(e) for e in exposures],
        recent_events=[EventOut.model_validate(e) for e in events],
        enrichment_json=enrichment_json,
        presence=[PresencePointOut(**p) for p in presence],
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


@router.get("/wifi/checklist", response_model=WifiChecklistOut)
async def wifi_checklist(settings: Settings = Depends(runtime_settings)) -> WifiChecklistOut:
    checks = build_wifi_checklist(settings)
    return WifiChecklistOut(
        ssid=settings.wifi_ssid or None,
        checks=[WifiCheckOut(**c.__dict__) for c in checks],
    )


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
) -> DeviceOut:
    row = await session.get(Device, device_id)
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    data = body.model_dump(exclude_unset=True)
    for key, value in data.items():
        setattr(row, key, value)
    await session.commit()
    await session.refresh(row)
    return DeviceOut.model_validate(row)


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
                "is_known",
                "is_trusted",
                "risk_score",
                "first_seen",
                "last_seen",
            ],
        )
        writer.writeheader()
        for d in rows:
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
                    "is_known": d.is_known,
                    "is_trusted": d.is_trusted,
                    "risk_score": d.risk_score,
                    "first_seen": d.first_seen.isoformat() if d.first_seen else "",
                    "last_seen": d.last_seen.isoformat() if d.last_seen else "",
                }
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=netscanner-devices.csv"},
        )

    payload = [DeviceOut.model_validate(d).model_dump(mode="json") for d in rows]
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=netscanner-devices.json"},
    )
