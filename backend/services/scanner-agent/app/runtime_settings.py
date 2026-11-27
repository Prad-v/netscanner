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
)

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
    }


def settings_from_row(base: Settings, row: AppSettings) -> Settings:
    update = {
        "host": row.host,
        "port": row.port,
        "data_dir": row.data_dir,
        "subnet": row.subnet or "",
        "own_network_confirmed": bool(row.own_network_confirmed),
        "discovery_interval_sec": row.discovery_interval_sec,
        "exposure_interval_sec": row.exposure_interval_sec,
        "monitor_interval_sec": row.monitor_interval_sec,
        "exposure_timeout_sec": row.exposure_timeout_sec,
        "exposure_concurrency": row.exposure_concurrency,
        "firewall_provider": row.firewall_provider,
        "firewall_url": row.firewall_url or "",
        "firewall_api_key": row.firewall_api_key or "",
        "firewall_verify_tls": bool(row.firewall_verify_tls),
        "history_days": row.history_days,
        "log_level": row.log_level,
        "force_demo": bool(row.force_demo),
        "skip_sweep": bool(row.skip_sweep),
        "probe_dns": bool(getattr(row, "probe_dns", True)),
        "probe_netbios": bool(getattr(row, "probe_netbios", True)),
        "probe_http": bool(getattr(row, "probe_http", True)),
        "probe_ssdp": bool(getattr(row, "probe_ssdp", True)),
        "probe_mdns": bool(getattr(row, "probe_mdns", True)),
        "probe_snmp": bool(getattr(row, "probe_snmp", True)),
        "probe_smb": bool(getattr(row, "probe_smb", True)),
    }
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
    if mask_secrets and data.get("firewall_api_key"):
        key = str(data["firewall_api_key"])
        data["firewall_api_key_set"] = True
        data["firewall_api_key"] = ""  # never echo secret; client sends only when changing
        data["firewall_api_key_hint"] = ("*" * min(8, len(key))) + (key[-4:] if len(key) > 4 else "")
    else:
        data["firewall_api_key_set"] = bool(row.firewall_api_key)
        data["firewall_api_key_hint"] = None
    return data
