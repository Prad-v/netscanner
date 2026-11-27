from __future__ import annotations

from functools import lru_cache

from app.firewall.base import FirewallProvider
from app.firewall.mock import MockFirewallProvider
from app.firewall.opnsense import OPNsenseFirewallProvider
from app.firewall.unifi import UniFiFirewallProvider
from app.runtime_settings import current_settings


@lru_cache
def get_firewall_provider() -> FirewallProvider:
    settings = current_settings()
    provider = settings.firewall_provider.lower().strip()
    if provider == "opnsense":
        return OPNsenseFirewallProvider(
            settings.firewall_url,
            settings.firewall_api_key,
            settings.firewall_verify_tls,
        )
    if provider == "unifi":
        return UniFiFirewallProvider(
            settings.firewall_url,
            settings.firewall_api_key,
            settings.firewall_verify_tls,
        )
    return MockFirewallProvider()
