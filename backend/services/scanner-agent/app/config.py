from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="NETSCANNER_",
        env_file=".env",
        extra="ignore",
    )

    api_token: str = Field(default="dev-token-change-me")
    host: str = "0.0.0.0"
    port: int = 8080
    data_dir: Path = Path("/data")

    # JWT sessions for mobile / dynamic clients (bootstrap with api_token once)
    jwt_secret: str = ""  # empty → derived from api_token
    jwt_issuer: str = "netscanner"
    jwt_access_ttl_sec: int = 3600
    jwt_refresh_ttl_sec: int = 2_592_000  # 30 days
    jwt_enabled: bool = True

    subnet: str = ""
    own_network_confirmed: bool = False

    # LAN discovery cadence (agent scheduler + make watch-discover). Default 30 minutes.
    discovery_interval_sec: int = 1800
    exposure_interval_sec: int = 3600
    monitor_interval_sec: int = 60

    exposure_timeout_sec: float = 1.0
    exposure_concurrency: int = 32

    firewall_provider: str = "mock"
    firewall_url: str = ""
    firewall_api_key: str = ""
    firewall_verify_tls: bool = True

    # Optional HTTPS webhook for join/leave/online alerts (Slack/Discord/ntfy/etc.)
    # Example ntfy: https://ntfy.sh/your-netscanner-topic
    notify_webhook_url: str = ""
    notify_quiet_start_hour: int = -1  # 0-23, -1 disables quiet hours
    notify_quiet_end_hour: int = -1
    notify_unknown_only: bool = False

    # Prefer router client list as inventory when firewall_provider is unifi|opnsense
    router_inventory: bool = True

    # Optional Wi‑Fi checklist hints (set by prepare-local-env when known)
    wifi_ssid: str = ""
    wifi_security: str = ""  # e.g. wpa3|wpa2|wpa|open|unknown
    # Comma-separated guest / IoT SSIDs (segregation checks)
    wifi_guest_ssids: str = ""
    # Comma-separated SSIDs the agent expects to join (unexpected association alert)
    wifi_expected_ssids: str = ""
    # Raise findings for unknown wireless clients seen via router inventory
    wifi_alert_unknown_clients: bool = True

    history_days: int = 90
    presence_days: int = 14
    log_level: str = "INFO"

    # When true, skip ARP/sweep and use synthetic demo hosts (CI/containers).
    force_demo: bool = False
    # When true, do not ping-sweep empty ARP tables.
    skip_sweep: bool = False
    # Optional host LAN IP injected by prepare-local-env (display / diagnostics).
    local_ip: str = ""

    # Enrichment probes (all on by default — toggle in Dashboard → Settings)
    probe_dns: bool = True
    probe_netbios: bool = True
    probe_http: bool = True
    probe_ssdp: bool = True
    probe_mdns: bool = True
    probe_snmp: bool = True
    probe_smb: bool = True

    # Health report / automation
    report_interval_sec: int = 604800
    webhook_secret: str = ""
    mqtt_url: str = ""
    mqtt_topic_prefix: str = "netscanner"
    backup_webhook_url: str = ""
    sync_passphrase: str = ""

    # WAN health check targets (consented egress probes only)
    wan_check_host: str = "1.1.1.1"
    wan_check_dns: str = "dns.google"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "netscanner.db"


@lru_cache
def get_settings() -> Settings:
    return Settings()
