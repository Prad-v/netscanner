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
    notes: str | None = None
    hostname: str | None = None
    display_name: str | None = None
    owner: str | None = None
    device_type: str | None = None
    brand: str | None = None
    model: str | None = None


class DeviceOut(BaseModel):
    id: int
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
    notes: str | None
    first_seen: datetime
    last_seen: datetime
    online: bool
    risk_score: float

    model_config = {"from_attributes": True}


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
    discovery_interval_sec: int = 1800
    probes_enabled: int = 7
    probes_total: int = 7


class WifiCheckOut(BaseModel):
    id: str
    title: str
    status: str
    detail: str
    action: str


class WifiChecklistOut(BaseModel):
    ssid: str | None = None
    checks: list[WifiCheckOut]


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


DeviceDetailOut.model_rebuild()

