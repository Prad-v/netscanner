"""Pull UniFi / OPNsense client lists as primary LAN inventory when configured."""

from __future__ import annotations

import json
import logging

from app.config import Settings
from app.dhcp import fetch_opnsense_leases, fetch_unifi_clients
from app.discovery import DiscoveredHost, normalize_mac
from app.oui import vendor_from_mac

logger = logging.getLogger(__name__)


def _enrichment_from_info(info: dict, source: str) -> str | None:
    notes: dict[str, str] = {"router_source": source}
    for key in ("ssid", "ap", "wired", "signal", "router_client_id", "channel", "band"):
        if info.get(key):
            notes[key if key != "wired" else "link"] = (
                ("wired" if info.get("wired") == "1" else "wireless") if key == "wired" else info[key]
            )
    if len(notes) <= 1:
        return None
    return json.dumps({"notes": notes})


async def fetch_router_hosts(settings: Settings) -> list[DiscoveredHost]:
    if not settings.router_inventory:
        return []
    provider = (settings.firewall_provider or "mock").lower().strip()
    if provider not in {"unifi", "opnsense"}:
        return []
    if not settings.firewall_url or not settings.firewall_api_key:
        return []

    if provider == "unifi":
        rows = await fetch_unifi_clients(
            settings.firewall_url, settings.firewall_api_key, settings.firewall_verify_tls
        )
        source = "unifi"
    else:
        rows = await fetch_opnsense_leases(
            settings.firewall_url, settings.firewall_api_key, settings.firewall_verify_tls
        )
        source = "opnsense"

    hosts: list[DiscoveredHost] = []
    for ip, info in rows.items():
        mac = info.get("mac")
        if mac:
            mac = normalize_mac(mac)
        hostname = info.get("hostname")
        vendor = vendor_from_mac(mac) if mac else None
        hosts.append(
            DiscoveredHost(
                ip=ip,
                mac=mac or f"02:00:00:00:{int(ip.split('.')[-1]):02x}:01",
                hostname=hostname,
                vendor=vendor,
                protocols="dhcp,router",
                enrichment=_enrichment_from_info(info, source),
                source=source,
            )
        )
    logger.info("Router inventory (%s): %d clients", source, len(hosts))
    return hosts


def merge_host_lists(*groups: list[DiscoveredHost]) -> list[DiscoveredHost]:
    """Merge by IP; prefer real MAC + hostname from later groups when richer."""
    by_ip: dict[str, DiscoveredHost] = {}
    for group in groups:
        for host in group:
            cur = by_ip.get(host.ip)
            if cur is None:
                by_ip[host.ip] = host
                continue
            mac = host.mac if host.mac and not host.mac.startswith("02:00:00") else cur.mac
            if cur.mac and cur.mac.startswith("02:00:00") and host.mac:
                mac = host.mac
            hostname = host.hostname or cur.hostname
            protocols = ",".join(
                sorted(
                    {
                        p.strip()
                        for p in f"{cur.protocols or ''},{host.protocols or ''}".split(",")
                        if p.strip()
                    }
                )
            )
            by_ip[host.ip] = DiscoveredHost(
                ip=host.ip,
                mac=mac,
                hostname=hostname,
                vendor=host.vendor or cur.vendor,
                brand=host.brand or cur.brand,
                model=host.model or cur.model,
                device_type=host.device_type or cur.device_type,
                os_guess=host.os_guess or cur.os_guess,
                protocols=protocols or None,
                enrichment=host.enrichment or cur.enrichment,
                source=host.source or cur.source,
            )
    return list(by_ip.values())
