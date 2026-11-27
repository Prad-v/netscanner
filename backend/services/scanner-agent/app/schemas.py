from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class ConsentRequest(BaseModel):
    own_network_confirmed: bool
    subnet_scope: str | None = None


class ConsentResponse(BaseModel):
    own_network_confirmed: bool
    confirmed_at: datetime | None
    subnet_scope: str | None
    scanning_enabled: bool


class DeviceUpdate(BaseModel):
    is_known: bool | None = None
    is_trusted: bool | None = None
    alert_muted: bool | None = None
    notes: str | None = None
    hostname: str | None = None
    display_name: str | None = None
    owner: str | None = None
    device_type: str | None = None
    brand: str | None = None
    model: str | None = None


class DeviceOut(BaseModel):
    id: int
    stable_id: str | None = None
    mac: str
    ip: str
    hostname: str | None
    display_name: str | None = None
    owner: str | None = None
    vendor: str | None
    brand: str | None = None
    model: str | None = None
    device_type: str | None = None
    os_guess: str | None = None
    protocols: str | None = None
    is_known: bool
    is_trusted: bool
    alert_muted: bool = False
    identity_confidence: float = 1.0
    anomaly_score: float = 0.0
    baseline_ports_json: str | None = None
    baseline_captured_at: datetime | None = None
    notes: str | None
    first_seen: datetime
    last_seen: datetime
    online: bool
    risk_score: float
    link_type: str | None = None  # wired|wireless
    wifi_ssid: str | None = None
    wifi_ap: str | None = None
    wifi_signal: float | None = None
    wifi_channel: int | None = None
    wifi_band: str | None = None

    model_config = {"from_attributes": True}


class MacHistoryOut(BaseModel):
    mac: str
    first_seen: str | None = None
    last_seen: str | None = None


class DispositionRequest(BaseModel):
    action: Literal["trust", "block", "guest"]
    confirm: bool = False
    reason: str = "User disposition"
    unmute: bool = True


class DispositionOut(BaseModel):
    device: DeviceOut
    action: str
    firewall_status: str | None = None
    message: str


class PresencePointOut(BaseModel):
    bucket_hour: str
    online: bool
    samples: int


class DeviceDetailOut(DeviceOut):
    enrichment: str | None = None
    exposures: list["ExposureOut"] = []
    recent_events: list["EventOut"] = []
    enrichment_json: dict[str, Any] | None = None
    presence: list[PresencePointOut] = []
    mac_history: list[MacHistoryOut] = []


class ExposureOut(BaseModel):
    id: int
    device_id: int
    port: int
    protocol: str
    service_name: str | None
    severity: str
    expected: bool
    hardening_hint: str | None
    first_seen: datetime
    last_seen: datetime
    open: bool

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: int
    device_id: int | None
    title: str
    detail: str
    severity: str
    recommended_action: str | None
    status: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class FindingUpdate(BaseModel):
    status: Literal["open", "acked", "resolved", "blocked"]


class EventOut(BaseModel):
    id: int
    device_id: int | None
    event_type: str
    message: str
    severity: str
    created_at: datetime

    model_config = {"from_attributes": True}


class FirewallActionRequest(BaseModel):
    action: Literal[
        "block_ip",
        "unblock_ip",
        "quarantine_mac",
        "unquarantine_mac",
        "pause_mac",
        "unpause_mac",
    ]
    device_id: int | None = None
    target: str = Field(..., description="IP or MAC depending on action")
    reason: str = "User-approved defensive action"
    confirm: bool = False


class FirewallActionOut(BaseModel):
    id: int
    device_id: int | None
    action: str
    target: str
    status: str
    provider_response: str | None
    created_at: datetime
    confirmed_at: datetime | None

    model_config = {"from_attributes": True}


class OverviewOut(BaseModel):
    device_count: int
    online_count: int
    unknown_count: int
    open_findings: int
    high_risk_exposures: int
    subnet: str | None
    subnets: list[str] = []
    local_ip: str | None = None
    scan_mode: str = "live"
    scanning_enabled: bool
    firewall_provider: str
    last_scan_at: str | None = None
    last_scan_source: str | None = None
    last_scan_count: int = 0
    last_scan_subnet: str | None = None
    wifi_ssid: str | None = None
    wifi_security: str | None = None
    wifi_band: str | None = None
    wifi_channel: int | None = None
    wifi_source: str | None = None
    wireless_count: int = 0
    wired_count: int = 0
    unknown_wireless_count: int = 0
    discovery_interval_sec: int = 1800
    probes_enabled: int = 7
    probes_total: int = 7
    wan_up: bool | None = None
    wan_latency_ms: float | None = None
    dns_ok: bool | None = None
    high_anomaly_count: int = 0
    ids_open_findings: int = 0
    pulse_level: str = "healthy"
    pulse_label: str = "Healthy"
    pulse_summary: str = ""
    attention_count: int = 0
    attention_items: list[dict[str, str]] = []


class WifiCheckOut(BaseModel):
    id: str
    title: str
    status: str
    detail: str
    action: str


class WifiChecklistOut(BaseModel):
    ssid: str | None = None
    security: str | None = None
    bssid: str | None = None
    channel: int | None = None
    band: str | None = None
    source: str | None = None
    checks: list[WifiCheckOut]


class WifiStatusOut(BaseModel):
    ssid: str | None = None
    bssid: str | None = None
    security: str | None = None
    channel: int | None = None
    band: str | None = None
    signal_dbm: float | None = None
    signal_pct: float | None = None
    link: str | None = None
    iface: str | None = None
    source: str = "none"
    detail: str | None = None


class AccessPointOut(BaseModel):
    id: int
    ap_id: str
    name: str | None = None
    mac: str | None = None
    model: str | None = None
    ip: str | None = None
    adopted: bool | None = None
    state: str | None = None
    clients: int | None = None
    radios: list[dict[str, Any]] | None = None
    source: str = "unifi"
    first_seen: str | None = None
    last_seen: str | None = None


class WifiSignalPointOut(BaseModel):
    sampled_at: str
    signal: float | None = None
    ssid: str | None = None
    ap: str | None = None
    channel: int | None = None
    band: str | None = None


class ScanTriggerOut(BaseModel):
    started: bool
    message: str


class AppSettingsOut(BaseModel):
    host: str
    port: int
    data_dir: str
    subnet: str  # one or more CIDRs, comma-separated
    subnets: list[str] = []
    own_network_confirmed: bool
    discovery_interval_sec: int
    exposure_interval_sec: int
    monitor_interval_sec: int
    exposure_timeout_sec: float
    exposure_concurrency: int
    firewall_provider: str
    firewall_url: str
    firewall_api_key: str = ""
    firewall_api_key_set: bool = False
    firewall_api_key_hint: str | None = None
    firewall_verify_tls: bool
    history_days: int
    log_level: str
    force_demo: bool
    skip_sweep: bool
    probe_dns: bool = True
    probe_netbios: bool = True
    probe_http: bool = True
    probe_ssdp: bool = True
    probe_mdns: bool = True
    probe_snmp: bool = True
    probe_smb: bool = True
    notify_webhook_url: str = ""
    notify_quiet_start_hour: int = -1
    notify_quiet_end_hour: int = -1
    notify_unknown_only: bool = False
    report_interval_sec: int = 604800
    webhook_secret: str = ""
    webhook_secret_set: bool = False
    webhook_secret_hint: str | None = None
    mqtt_url: str = ""
    mqtt_topic_prefix: str = "netscanner"
    backup_webhook_url: str = ""
    sync_passphrase: str = ""
    sync_passphrase_set: bool = False
    sync_passphrase_hint: str | None = None
    wan_check_host: str = "1.1.1.1"
    wan_check_dns: str = "dns.google"
    updated_at: str | None = None
    restart_required_fields: list[str] = []


class AppSettingsUpdate(BaseModel):
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    data_dir: str | None = None
    subnet: str | None = None
    own_network_confirmed: bool | None = None
    discovery_interval_sec: int | None = Field(default=None, ge=30, le=86400)
    exposure_interval_sec: int | None = Field(default=None, ge=60, le=604800)
    monitor_interval_sec: int | None = Field(default=None, ge=30, le=86400)
    exposure_timeout_sec: float | None = Field(default=None, ge=0.1, le=30.0)
    exposure_concurrency: int | None = Field(default=None, ge=1, le=256)
    firewall_provider: Literal["mock", "opnsense", "unifi"] | None = None
    firewall_url: str | None = None
    firewall_api_key: str | None = None
    firewall_verify_tls: bool | None = None
    history_days: int | None = Field(default=None, ge=1, le=3650)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] | None = None
    force_demo: bool | None = None
    skip_sweep: bool | None = None
    probe_dns: bool | None = None
    probe_netbios: bool | None = None
    probe_http: bool | None = None
    probe_ssdp: bool | None = None
    probe_mdns: bool | None = None
    probe_snmp: bool | None = None
    probe_smb: bool | None = None
    notify_webhook_url: str | None = None
    notify_quiet_start_hour: int | None = Field(default=None, ge=-1, le=23)
    notify_quiet_end_hour: int | None = Field(default=None, ge=-1, le=23)
    notify_unknown_only: bool | None = None
    report_interval_sec: int | None = Field(default=None, ge=3600, le=2592000)
    webhook_secret: str | None = None
    mqtt_url: str | None = None
    mqtt_topic_prefix: str | None = None
    backup_webhook_url: str | None = None
    sync_passphrase: str | None = None
    wan_check_host: str | None = None
    wan_check_dns: str | None = None


class AppSettingsSaveOut(BaseModel):
    settings: AppSettingsOut
    restart_required: list[str] = []
    message: str


class ScanRunOut(BaseModel):
    id: int
    scan_type: str
    source: str
    subnet: str | None
    status: str
    device_count: int
    detail_json: str | None = None
    error_message: str | None = None
    started_at: datetime
    finished_at: datetime | None = None

    model_config = {"from_attributes": True}


class IngestHost(BaseModel):
    ip: str
    mac: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    brand: str | None = None
    model: str | None = None
    device_type: str | None = None
    os_guess: str | None = None
    protocols: str | None = None
    enrichment: str | None = None
    source: str = "host"


class ToolResultOut(BaseModel):
    ok: bool
    tool: str
    target: str
    output: str
    summary: str


class IngestHostsRequest(BaseModel):
    hosts: list[IngestHost]
    subnet: str | None = None
    replace: bool = True


class IngestHostsResponse(BaseModel):
    upserted: int
    subnet: str
    message: str


class PushRegisterRequest(BaseModel):
    platform: str = Field(default="ntfy", max_length=32)
    token: str = Field(..., min_length=4, max_length=512)
    label: str | None = Field(default=None, max_length=128)


class PushRegisterOut(BaseModel):
    id: int
    platform: str
    label: str | None
    message: str


class HealthReportOut(BaseModel):
    generated_at: str
    summary: str
    markdown: str
    json_payload: dict[str, Any]


class TimelineItemOut(BaseModel):
    kind: str
    id: int
    device_id: int | None = None
    title: str
    detail: str
    severity: str = "info"
    created_at: str


class HouseholdUserOut(BaseModel):
    id: int
    username: str
    role: str
    created_at: datetime

    model_config = {"from_attributes": True}


class HouseholdUserCreate(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)
    role: Literal["admin", "viewer"] = "viewer"


class HouseholdUserUpdate(BaseModel):
    password: str | None = Field(default=None, min_length=8, max_length=128)
    role: Literal["admin", "viewer"] | None = None


class SyncExportOut(BaseModel):
    format: str = "netscanner-roster-v1"
    ciphertext: str
    salt: str
    message: str


class SyncImportRequest(BaseModel):
    ciphertext: str
    salt: str
    passphrase: str | None = None


class SyncImportOut(BaseModel):
    updated: int
    created: int
    message: str


class IdsSignalOut(BaseModel):
    kind: str
    severity: str
    title: str
    detail: str
    device_id: int | None = None
    recommended_action: str | None = None


class IdsStatusOut(BaseModel):
    signals: list[IdsSignalOut] = []
    arp_neighbors: int = 0
    baselines_captured: int = 0
    high_anomaly_devices: int = 0


class IdsBaselineOut(BaseModel):
    captured: int
    message: str


DeviceDetailOut.model_rebuild()

