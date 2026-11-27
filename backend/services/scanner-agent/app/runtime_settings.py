"""DB-backed runtime settings overlay on top of env bootstrap Settings."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.models import AppSettings, utcnow

logger = logging.getLogger(__name__)

_runtime: Settings | None = None

PROBE_FIELDS = (
    "probe_dns",
    "probe_netbios",
    "probe_http",
    "probe_ssdp",
    "probe_mdns",
    "probe_snmp",
    "probe_smb",
)

NOTIFY_FIELDS = (
    "notify_webhook_url",
    "notify_quiet_start_hour",
    "notify_quiet_end_hour",
    "notify_unknown_only",
)

AUTOMATION_FIELDS = (
    "report_interval_sec",
    "webhook_secret",
    "mqtt_url",
    "mqtt_topic_prefix",
    "backup_webhook_url",
    "sync_passphrase",
    "wan_check_host",
    "wan_check_dns",
)

# Fields persisted in app_settings and editable via UI / API.
PERSISTED_FIELDS = (
    "host",
    "port",
    "data_dir",
    "subnet",
    "own_network_confirmed",
    "discovery_interval_sec",
    "exposure_interval_sec",
    "monitor_interval_sec",
    "exposure_timeout_sec",
    "exposure_concurrency",
    "firewall_provider",
    "firewall_url",
    "firewall_api_key",
    "firewall_verify_tls",
    "history_days",
    "log_level",
    "force_demo",
    "skip_sweep",
    *PROBE_FIELDS,
    *NOTIFY_FIELDS,
    *AUTOMATION_FIELDS,
)

SECRET_FIELDS = frozenset({"firewall_api_key", "webhook_secret", "sync_passphrase"})

# Changing these requires process restart to take full effect.
RESTART_REQUIRED_FIELDS = frozenset({"host", "port", "data_dir", "log_level"})


def current_settings() -> Settings:
    return _runtime or get_settings()


def set_runtime_cache(settings: Settings) -> None:
    global _runtime
    _runtime = settings


def clear_runtime_cache() -> None:
    global _runtime
    _runtime = None


def _row_values_from_settings(settings: Settings) -> dict[str, Any]:
    return {
        "host": settings.host,
        "port": settings.port,
        "data_dir": str(settings.data_dir),
        "subnet": settings.subnet or "",
        "own_network_confirmed": bool(settings.own_network_confirmed),
        "discovery_interval_sec": int(settings.discovery_interval_sec),
        "exposure_interval_sec": int(settings.exposure_interval_sec),
        "monitor_interval_sec": int(settings.monitor_interval_sec),
        "exposure_timeout_sec": float(settings.exposure_timeout_sec),
        "exposure_concurrency": int(settings.exposure_concurrency),
        "firewall_provider": settings.firewall_provider,
        "firewall_url": settings.firewall_url or "",
        "firewall_api_key": settings.firewall_api_key or "",
        "firewall_verify_tls": bool(settings.firewall_verify_tls),
        "history_days": int(settings.history_days),
        "log_level": settings.log_level,
        "force_demo": bool(settings.force_demo),
        "skip_sweep": bool(settings.skip_sweep),
        "probe_dns": bool(settings.probe_dns),
        "probe_netbios": bool(settings.probe_netbios),
        "probe_http": bool(settings.probe_http),
        "probe_ssdp": bool(settings.probe_ssdp),
        "probe_mdns": bool(settings.probe_mdns),
        "probe_snmp": bool(settings.probe_snmp),
        "probe_smb": bool(settings.probe_smb),
        "notify_webhook_url": settings.notify_webhook_url or "",
        "notify_quiet_start_hour": int(settings.notify_quiet_start_hour),
        "notify_quiet_end_hour": int(settings.notify_quiet_end_hour),
        "notify_unknown_only": bool(settings.notify_unknown_only),
        "report_interval_sec": int(settings.report_interval_sec),
        "webhook_secret": settings.webhook_secret or "",
        "mqtt_url": settings.mqtt_url or "",
        "mqtt_topic_prefix": settings.mqtt_topic_prefix or "netscanner",
        "backup_webhook_url": settings.backup_webhook_url or "",
        "sync_passphrase": settings.sync_passphrase or "",
        "wan_check_host": settings.wan_check_host or "1.1.1.1",
        "wan_check_dns": settings.wan_check_dns or "dns.google",
    }


def settings_from_row(base: Settings, row: AppSettings) -> Settings:
    update = {k: getattr(row, k, None) for k in PERSISTED_FIELDS}
    # Normalize empties
    update["subnet"] = (update.get("subnet") or "") if update.get("subnet") is not None else ""
    update["firewall_url"] = update.get("firewall_url") or ""
    update["firewall_api_key"] = update.get("firewall_api_key") or ""
    update["notify_webhook_url"] = update.get("notify_webhook_url") or ""
    update["webhook_secret"] = update.get("webhook_secret") or ""
    update["mqtt_url"] = update.get("mqtt_url") or ""
    update["mqtt_topic_prefix"] = update.get("mqtt_topic_prefix") or "netscanner"
    update["backup_webhook_url"] = update.get("backup_webhook_url") or ""
    update["sync_passphrase"] = update.get("sync_passphrase") or ""
    update["wan_check_host"] = update.get("wan_check_host") or "1.1.1.1"
    update["wan_check_dns"] = update.get("wan_check_dns") or "dns.google"
    update["notify_quiet_start_hour"] = int(getattr(row, "notify_quiet_start_hour", -1))
    update["notify_quiet_end_hour"] = int(getattr(row, "notify_quiet_end_hour", -1))
    update["notify_unknown_only"] = bool(getattr(row, "notify_unknown_only", False))
    update["report_interval_sec"] = int(getattr(row, "report_interval_sec", 604800))
    for p in PROBE_FIELDS:
        update[p] = bool(getattr(row, p, True))
    return base.model_copy(update=update)


async def get_or_create_app_settings(session: AsyncSession, seed: Settings | None = None) -> AppSettings:
    row = (await session.execute(select(AppSettings).limit(1))).scalar_one_or_none()
    if row:
        return row
    base = seed or get_settings()
    values = _row_values_from_settings(base)
    row = AppSettings(**values, updated_at=utcnow())
    session.add(row)
    await session.commit()
    await session.refresh(row)
    logger.info("Seeded app_settings from environment defaults")
    return row


async def load_runtime_settings(session: AsyncSession) -> Settings:
    base = get_settings()
    row = await get_or_create_app_settings(session, seed=base)
    effective = settings_from_row(base, row)
    set_runtime_cache(effective)
    return effective


async def update_app_settings(session: AsyncSession, patch: dict[str, Any]) -> tuple[AppSettings, list[str]]:
    """Apply patch to singleton app_settings. Returns (row, restart_required_fields)."""
    base = get_settings()
    row = await get_or_create_app_settings(session, seed=base)
    restart_needed: list[str] = []
    for key, value in patch.items():
        if key not in PERSISTED_FIELDS or value is None:
            continue
        if key == "data_dir":
            value = str(value)
        if key in RESTART_REQUIRED_FIELDS and getattr(row, key) != value:
            restart_needed.append(key)
        setattr(row, key, value)
    row.updated_at = utcnow()
    await session.commit()
    await session.refresh(row)
    effective = settings_from_row(base, row)
    set_runtime_cache(effective)
    try:
        logging.getLogger().setLevel(effective.log_level.upper())
    except Exception:
        pass
    return row, restart_needed


def row_to_public_dict(row: AppSettings, *, mask_secrets: bool = True) -> dict[str, Any]:
    data = {k: getattr(row, k) for k in PERSISTED_FIELDS}
    data["updated_at"] = row.updated_at.isoformat() + "Z" if row.updated_at else None
    data["restart_required_fields"] = sorted(RESTART_REQUIRED_FIELDS)

    if mask_secrets:
        for field in SECRET_FIELDS:
            raw = data.get(field) or ""
            set_key = f"{field}_set"
            hint_key = f"{field}_hint"
            if field == "firewall_api_key":
                data["firewall_api_key_set"] = bool(raw)
                data["firewall_api_key"] = ""
                data["firewall_api_key_hint"] = (
                    ("*" * min(8, len(str(raw)))) + (str(raw)[-4:] if len(str(raw)) > 4 else "")
                    if raw
                    else None
                )
            else:
                data[set_key] = bool(raw)
                data[field] = ""
                data[hint_key] = ("********" if raw else None)
    else:
        data["firewall_api_key_set"] = bool(row.firewall_api_key)
        data["firewall_api_key_hint"] = None
        data["webhook_secret_set"] = bool(getattr(row, "webhook_secret", ""))
        data["sync_passphrase_set"] = bool(getattr(row, "sync_passphrase", ""))
    return data
