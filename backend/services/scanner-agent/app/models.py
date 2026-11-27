from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utcnow() -> datetime:
    return datetime.utcnow()


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    stable_id: Mapped[str | None] = mapped_column(String(36), unique=True, index=True, nullable=True)
    mac: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    brand: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    device_type: Mapped[str | None] = mapped_column(String(64), nullable=True)  # router|phone|laptop|…
    os_guess: Mapped[str | None] = mapped_column(String(128), nullable=True)
    protocols: Mapped[str | None] = mapped_column(Text, nullable=True)  # comma-separated
    enrichment: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON blob of probe notes
    is_known: Mapped[bool] = mapped_column(Boolean, default=False)
    is_trusted: Mapped[bool] = mapped_column(Boolean, default=False)
    alert_muted: Mapped[bool] = mapped_column(Boolean, default=False)
    identity_confidence: Mapped[float] = mapped_column(Float, default=1.0)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    baseline_ports_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    baseline_captured_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    online: Mapped[bool] = mapped_column(Boolean, default=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)

    exposures: Mapped[list["Exposure"]] = relationship(back_populates="device", cascade="all, delete-orphan")
    events: Mapped[list["DeviceEvent"]] = relationship(back_populates="device", cascade="all, delete-orphan")
    mac_history: Mapped[list["DeviceMacHistory"]] = relationship(
        back_populates="device", cascade="all, delete-orphan"
    )


class DeviceMacHistory(Base):
    """MAC addresses previously associated with a stable device identity."""

    __tablename__ = "device_mac_history"
    __table_args__ = (UniqueConstraint("device_id", "mac", name="uq_device_mac_hist"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    mac: Mapped[str] = mapped_column(String(32), index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    device: Mapped["Device"] = relationship(back_populates="mac_history")


class Exposure(Base):
    __tablename__ = "exposures"
    __table_args__ = (UniqueConstraint("device_id", "port", "protocol", name="uq_device_port_proto"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")
    service_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="info")
    expected: Mapped[bool] = mapped_column(Boolean, default=False)
    hardening_hint: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    open: Mapped[bool] = mapped_column(Boolean, default=True)

    device: Mapped["Device"] = relationship(back_populates="exposures")


class DeviceEvent(Base):
    __tablename__ = "device_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    message: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), default="info")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)

    device: Mapped["Device | None"] = relationship(back_populates="events")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    title: Mapped[str] = mapped_column(String(255))
    detail: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    recommended_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="open")  # open|acked|resolved|blocked
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class FirewallAction(Base):
    __tablename__ = "firewall_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(32), default="proposed")
    provider_response: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class ConsentState(Base):
    __tablename__ = "consent_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    own_network_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    subnet_scope: Mapped[str | None] = mapped_column(String(64), nullable=True)


class PresenceSample(Base):
    """Hourly presence samples for Fing-like 'who was home' timelines."""

    __tablename__ = "presence_samples"
    __table_args__ = (UniqueConstraint("device_id", "bucket_hour", name="uq_presence_device_hour"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    bucket_hour: Mapped[datetime] = mapped_column(DateTime, index=True)
    online: Mapped[bool] = mapped_column(Boolean, default=True)
    samples: Mapped[int] = mapped_column(Integer, default=1)


class ScanState(Base):
    """Singleton-ish row tracking last successful LAN inventory."""

    __tablename__ = "scan_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_scan_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_scan_count: Mapped[int] = mapped_column(Integer, default=0)
    last_scan_subnet: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AppSettings(Base):
    """Singleton row for runtime config (seeded from env, editable in UI)."""

    __tablename__ = "app_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host: Mapped[str] = mapped_column(String(64), default="0.0.0.0")
    port: Mapped[int] = mapped_column(Integer, default=8080)
    data_dir: Mapped[str] = mapped_column(String(512), default="/data")
    subnet: Mapped[str] = mapped_column(String(64), default="")
    own_network_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    discovery_interval_sec: Mapped[int] = mapped_column(Integer, default=1800)
    exposure_interval_sec: Mapped[int] = mapped_column(Integer, default=3600)
    monitor_interval_sec: Mapped[int] = mapped_column(Integer, default=60)
    exposure_timeout_sec: Mapped[float] = mapped_column(Float, default=1.0)
    exposure_concurrency: Mapped[int] = mapped_column(Integer, default=32)
    firewall_provider: Mapped[str] = mapped_column(String(32), default="mock")
    firewall_url: Mapped[str] = mapped_column(String(512), default="")
    firewall_api_key: Mapped[str] = mapped_column(String(512), default="")
    firewall_verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    history_days: Mapped[int] = mapped_column(Integer, default=90)
    log_level: Mapped[str] = mapped_column(String(16), default="INFO")
    force_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    skip_sweep: Mapped[bool] = mapped_column(Boolean, default=False)
    probe_dns: Mapped[bool] = mapped_column(Boolean, default=True)
    probe_netbios: Mapped[bool] = mapped_column(Boolean, default=True)
    probe_http: Mapped[bool] = mapped_column(Boolean, default=True)
    probe_ssdp: Mapped[bool] = mapped_column(Boolean, default=True)
    probe_mdns: Mapped[bool] = mapped_column(Boolean, default=True)
    probe_snmp: Mapped[bool] = mapped_column(Boolean, default=True)
    probe_smb: Mapped[bool] = mapped_column(Boolean, default=True)
    notify_webhook_url: Mapped[str] = mapped_column(String(512), default="")
    notify_quiet_start_hour: Mapped[int] = mapped_column(Integer, default=-1)  # -1 = off
    notify_quiet_end_hour: Mapped[int] = mapped_column(Integer, default=-1)
    notify_unknown_only: Mapped[bool] = mapped_column(Boolean, default=False)
    report_interval_sec: Mapped[int] = mapped_column(Integer, default=604800)  # weekly
    webhook_secret: Mapped[str] = mapped_column(String(512), default="")
    mqtt_url: Mapped[str] = mapped_column(String(512), default="")
    mqtt_topic_prefix: Mapped[str] = mapped_column(String(128), default="netscanner")
    backup_webhook_url: Mapped[str] = mapped_column(String(512), default="")
    sync_passphrase: Mapped[str] = mapped_column(String(512), default="")
    wan_check_host: Mapped[str] = mapped_column(String(255), default="1.1.1.1")
    wan_check_dns: Mapped[str] = mapped_column(String(255), default="dns.google")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PushToken(Base):
    """Companion push / ntfy registration tokens."""

    __tablename__ = "push_tokens"
    __table_args__ = (UniqueConstraint("platform", "token", name="uq_push_platform_token"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    platform: Mapped[str] = mapped_column(String(32), default="ntfy")  # ntfy|ios|android|macos
    token: Mapped[str] = mapped_column(String(512))
    label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class HouseholdUser(Base):
    __tablename__ = "household_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # admin|viewer
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class WanSample(Base):
    """Periodic WAN / DNS health samples."""

    __tablename__ = "wan_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sampled_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    wan_up: Mapped[bool] = mapped_column(Boolean, default=False)
    dns_ok: Mapped[bool] = mapped_column(Boolean, default=False)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)


class ScanRun(Base):
    """Persisted history of discovery / exposure / ingest / enrich runs."""

    __tablename__ = "scan_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_type: Mapped[str] = mapped_column(String(32), index=True)  # discovery|exposure|enrich|ingest
    source: Mapped[str] = mapped_column(String(64), default="api")
    subnet: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="running")  # running|success|error
    device_count: Mapped[int] = mapped_column(Integer, default=0)
    detail_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AccessPoint(Base):
    """Own Wi‑Fi access points (typically from UniFi controller inventory)."""

    __tablename__ = "access_points"
    __table_args__ = (UniqueConstraint("ap_id", name="uq_access_point_ap_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ap_id: Mapped[str] = mapped_column(String(128), index=True)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mac: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    adopted: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    clients: Mapped[int | None] = mapped_column(Integer, nullable=True)
    radios_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="unifi")
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class WifiSignalSample(Base):
    """Per-device wireless signal / roam samples from router inventory."""

    __tablename__ = "wifi_signal_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    sampled_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    signal: Mapped[float | None] = mapped_column(Float, nullable=True)
    ssid: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ap: Mapped[str | None] = mapped_column(String(128), nullable=True)
    channel: Mapped[int | None] = mapped_column(Integer, nullable=True)
    band: Mapped[str | None] = mapped_column(String(16), nullable=True)
