from collections.abc import AsyncGenerator
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.config import get_settings


class Base(DeclarativeBase):
    pass


_engine = None
_session_factory: async_sessionmaker[AsyncSession] | None = None

_DEVICE_COLUMNS = {
    "brand": "ALTER TABLE devices ADD COLUMN brand VARCHAR(128)",
    "model": "ALTER TABLE devices ADD COLUMN model VARCHAR(128)",
    "device_type": "ALTER TABLE devices ADD COLUMN device_type VARCHAR(64)",
    "os_guess": "ALTER TABLE devices ADD COLUMN os_guess VARCHAR(128)",
    "protocols": "ALTER TABLE devices ADD COLUMN protocols TEXT",
    "enrichment": "ALTER TABLE devices ADD COLUMN enrichment TEXT",
    "display_name": "ALTER TABLE devices ADD COLUMN display_name VARCHAR(255)",
    "owner": "ALTER TABLE devices ADD COLUMN owner VARCHAR(128)",
    "stable_id": "ALTER TABLE devices ADD COLUMN stable_id VARCHAR(36)",
    "alert_muted": "ALTER TABLE devices ADD COLUMN alert_muted BOOLEAN DEFAULT 0",
    "identity_confidence": "ALTER TABLE devices ADD COLUMN identity_confidence FLOAT DEFAULT 1.0",
    "anomaly_score": "ALTER TABLE devices ADD COLUMN anomaly_score FLOAT DEFAULT 0.0",
    "baseline_ports_json": "ALTER TABLE devices ADD COLUMN baseline_ports_json TEXT",
    "baseline_captured_at": "ALTER TABLE devices ADD COLUMN baseline_captured_at DATETIME",
}

_APP_SETTINGS_COLUMNS = {
    "probe_dns": "ALTER TABLE app_settings ADD COLUMN probe_dns BOOLEAN DEFAULT 1",
    "probe_netbios": "ALTER TABLE app_settings ADD COLUMN probe_netbios BOOLEAN DEFAULT 1",
    "probe_http": "ALTER TABLE app_settings ADD COLUMN probe_http BOOLEAN DEFAULT 1",
    "probe_ssdp": "ALTER TABLE app_settings ADD COLUMN probe_ssdp BOOLEAN DEFAULT 1",
    "probe_mdns": "ALTER TABLE app_settings ADD COLUMN probe_mdns BOOLEAN DEFAULT 1",
    "probe_snmp": "ALTER TABLE app_settings ADD COLUMN probe_snmp BOOLEAN DEFAULT 1",
    "probe_smb": "ALTER TABLE app_settings ADD COLUMN probe_smb BOOLEAN DEFAULT 1",
    "notify_webhook_url": "ALTER TABLE app_settings ADD COLUMN notify_webhook_url VARCHAR(512) DEFAULT ''",
    "notify_quiet_start_hour": "ALTER TABLE app_settings ADD COLUMN notify_quiet_start_hour INTEGER DEFAULT -1",
    "notify_quiet_end_hour": "ALTER TABLE app_settings ADD COLUMN notify_quiet_end_hour INTEGER DEFAULT -1",
    "notify_unknown_only": "ALTER TABLE app_settings ADD COLUMN notify_unknown_only BOOLEAN DEFAULT 0",
    "report_interval_sec": "ALTER TABLE app_settings ADD COLUMN report_interval_sec INTEGER DEFAULT 604800",
    "webhook_secret": "ALTER TABLE app_settings ADD COLUMN webhook_secret VARCHAR(512) DEFAULT ''",
    "mqtt_url": "ALTER TABLE app_settings ADD COLUMN mqtt_url VARCHAR(512) DEFAULT ''",
    "mqtt_topic_prefix": "ALTER TABLE app_settings ADD COLUMN mqtt_topic_prefix VARCHAR(128) DEFAULT 'netscanner'",
    "backup_webhook_url": "ALTER TABLE app_settings ADD COLUMN backup_webhook_url VARCHAR(512) DEFAULT ''",
    "sync_passphrase": "ALTER TABLE app_settings ADD COLUMN sync_passphrase VARCHAR(512) DEFAULT ''",
    "wan_check_host": "ALTER TABLE app_settings ADD COLUMN wan_check_host VARCHAR(255) DEFAULT '1.1.1.1'",
    "wan_check_dns": "ALTER TABLE app_settings ADD COLUMN wan_check_dns VARCHAR(255) DEFAULT 'dns.google'",
}


def _ensure_data_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def init_engine() -> None:
    global _engine, _session_factory
    settings = get_settings()
    _ensure_data_dir(settings.data_dir)
    url = f"sqlite+aiosqlite:///{settings.db_path}"
    _engine = create_async_engine(url, echo=False)
    _session_factory = async_sessionmaker(_engine, expire_on_commit=False)


async def _migrate_sqlite(conn) -> None:
    def sync_migrate(connection):
        rows = connection.execute(text("PRAGMA table_info(devices)")).fetchall()
        existing = {row[1] for row in rows}
        for name, ddl in _DEVICE_COLUMNS.items():
            if name not in existing:
                connection.execute(text(ddl))

        # app_settings may not exist yet on brand-new DBs (create_all handles it).
        tables = {r[0] for r in connection.execute(text("SELECT name FROM sqlite_master WHERE type='table'")).fetchall()}
        if "app_settings" in tables:
            as_rows = connection.execute(text("PRAGMA table_info(app_settings)")).fetchall()
            as_existing = {row[1] for row in as_rows}
            for name, ddl in _APP_SETTINGS_COLUMNS.items():
                if name not in as_existing:
                    connection.execute(text(ddl))

    await conn.run_sync(sync_migrate)


async def init_db() -> None:
    if _engine is None:
        init_engine()
    assert _engine is not None
    from app import models  # noqa: F401

    async with _engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await _migrate_sqlite(conn)


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    if _session_factory is None:
        init_engine()
    assert _session_factory is not None
    async with _session_factory() as session:
        yield session


def session_factory() -> async_sessionmaker[AsyncSession]:
    if _session_factory is None:
        init_engine()
    assert _session_factory is not None
    return _session_factory
