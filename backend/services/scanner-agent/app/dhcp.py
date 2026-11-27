"""DHCP lease parsing helpers (defensive hostname enrichment).

Supports ISC dhcpd.leases files and optional UniFi / OPNsense lease APIs
when firewall credentials are configured.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

import httpx

logger = logging.getLogger(__name__)

LEASE_BLOCK_RE = re.compile(
    r"lease\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s*\{(?P<body>.*?)\}",
    re.DOTALL | re.IGNORECASE,
)
MAC_RE = re.compile(r"hardware\s+ethernet\s+([0-9a-fA-F:]+)\s*;")
HOST_RE = re.compile(r'(?:client-hostname|host-name)\s+"([^"]+)"\s*;')


def parse_dhcpd_leases(text: str) -> dict[str, dict[str, str]]:
    """Return map ip -> {mac, hostname} from ISC dhcpd.leases content."""
    by_ip: dict[str, dict[str, str]] = {}
    for match in LEASE_BLOCK_RE.finditer(text or ""):
        ip = match.group("ip")
        body = match.group("body")
        if re.search(r"\bbinding state\s+free\b", body, re.I):
            continue
        mac_m = MAC_RE.search(body)
        host_m = HOST_RE.search(body)
        entry: dict[str, str] = {}
        if mac_m:
            entry["mac"] = mac_m.group(1).lower()
        if host_m:
            entry["hostname"] = host_m.group(1).strip()
        if entry:
            by_ip[ip] = entry
    return by_ip


def load_local_dhcp_leases(paths: list[Path] | None = None) -> dict[str, dict[str, str]]:
    candidates = paths or [
        Path("/var/lib/dhcp/dhcpd.leases"),
        Path("/var/db/dhcpd.leases"),
        Path("/var/lib/dhcpd/dhcpd.leases"),
        Path("/data/dhcpd.leases"),
    ]
    merged: dict[str, dict[str, str]] = {}
    for path in candidates:
        try:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            parsed = parse_dhcpd_leases(text)
            merged.update(parsed)
            logger.info("Loaded %d DHCP leases from %s", len(parsed), path)
        except OSError as exc:
            logger.debug("dhcp leases read failed %s: %s", path, exc)
    return merged


async def fetch_opnsense_leases(base_url: str, api_key: str, verify_tls: bool = True) -> dict[str, dict[str, str]]:
    """Best-effort DHCPv4 lease pull from OPNsense."""
    if not base_url or not api_key:
        return {}
    url = f"{base_url.rstrip('/')}/api/dhcpv4/leases/searchLease"
    headers, auth = _opnsense_auth(api_key)
    out: dict[str, dict[str, str]] = {}
    try:
        async with httpx.AsyncClient(verify=verify_tls, timeout=10.0, auth=auth) as client:
            resp = await client.get(url, headers=headers)
            if resp.status_code >= 400:
                # Older/alternate endpoint
                resp = await client.get(
                    f"{base_url.rstrip('/')}/api/dhcpv4/leases/search_lease",
                    headers=headers,
                )
            if resp.status_code >= 400:
                logger.debug("OPNsense DHCP leases HTTP %s", resp.status_code)
                return {}
            data = resp.json()
    except Exception as exc:
        logger.debug("OPNsense DHCP fetch failed: %s", exc)
        return {}

    rows = data.get("rows") or data.get("leases") or data if isinstance(data, list) else []
    for row in rows:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("address") or row.get("ip") or "").strip()
        if not ip:
            continue
        entry: dict[str, str] = {}
        mac = str(row.get("mac") or row.get("hwaddr") or "").strip().lower()
        host = str(row.get("hostname") or row.get("descr") or "").strip()
        if mac:
            entry["mac"] = mac
        if host and host not in {"-", "unknown"}:
            entry["hostname"] = host
        if entry:
            out[ip] = entry
    return out


async def fetch_unifi_clients(base_url: str, api_key: str, verify_tls: bool = True) -> dict[str, dict[str, str]]:
    """Best-effort UniFi client list (hostname + MAC by IP)."""
    if not base_url or not api_key:
        return {}
    headers = {"X-API-KEY": api_key, "Accept": "application/json"}
    paths = [
        "/proxy/network/api/s/default/stat/sta",
        "/proxy/network/v2/api/site/default/clients/active",
        "/api/s/default/stat/sta",
    ]
    payload = None
    try:
        async with httpx.AsyncClient(verify=verify_tls, timeout=10.0) as client:
            for path in paths:
                resp = await client.get(f"{base_url.rstrip('/')}{path}", headers=headers)
                if resp.status_code < 400:
                    payload = resp.json()
                    break
    except Exception as exc:
        logger.debug("UniFi client fetch failed: %s", exc)
        return {}
    if payload is None:
        return {}

    rows = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(rows, list):
        return {}
    out: dict[str, dict[str, str]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("ip") or row.get("last_ip") or "").strip()
        if not ip:
            continue
        entry: dict[str, str] = {}
        mac = str(row.get("mac") or "").strip().lower()
        host = str(row.get("hostname") or row.get("name") or row.get("oui") or "").strip()
        if mac:
            entry["mac"] = mac
        if host and host not in {"-", "Unknown"}:
            entry["hostname"] = host
        ssid = str(row.get("essid") or row.get("ssid") or "").strip()
        if ssid:
            entry["ssid"] = ssid
        ap = str(row.get("ap_mac") or row.get("sw_mac") or row.get("ap_name") or "").strip()
        if ap:
            entry["ap"] = ap
        if "is_wired" in row:
            entry["wired"] = "1" if row.get("is_wired") else "0"
        elif row.get("uptime") is not None and row.get("essid"):
            entry["wired"] = "0"
        signal = row.get("signal") or row.get("rssi") or row.get("satisfaction")
        if signal is not None:
            entry["signal"] = str(signal)
        channel = row.get("channel") or row.get("channel_")
        if channel is not None:
            entry["channel"] = str(channel)
        radio = str(row.get("radio") or row.get("radio_name") or "").lower()
        if "6e" in radio or radio in {"6e", "6g", "wifi6e"}:
            entry["band"] = "6"
        elif "5" in radio or radio in {"na", "ac", "ax", "ng"}:
            # UniFi often uses na/ac for 5 GHz and ng for 2.4
            entry["band"] = "2.4" if radio in {"ng", "2g", "2.4"} else "5"
        elif channel is not None:
            try:
                ch = int(channel)
                entry["band"] = "2.4" if 1 <= ch <= 14 else "5"
            except (TypeError, ValueError):
                pass
        cid = str(row.get("_id") or row.get("user_id") or row.get("id") or "").strip()
        if cid:
            entry["router_client_id"] = cid
        if entry:
            out[ip] = entry
    return out


def _opnsense_auth(api_key: str):
    """Support key:secret Basic auth or Bearer token."""
    if ":" in api_key and not api_key.lower().startswith("bearer "):
        key, secret = api_key.split(":", 1)
        return {}, (key, secret)
    token = api_key.removeprefix("Bearer ").strip()
    return {"Authorization": f"Bearer {token}"}, None


async def collect_dhcp_hints(
    *,
    provider: str = "mock",
    firewall_url: str = "",
    firewall_api_key: str = "",
    verify_tls: bool = True,
) -> dict[str, dict[str, str]]:
    """Merge local lease files with optional router DHCP/client APIs."""
    merged = load_local_dhcp_leases()
    provider = (provider or "mock").lower().strip()
    if provider == "opnsense":
        remote = await fetch_opnsense_leases(firewall_url, firewall_api_key, verify_tls)
        merged.update(remote)
    elif provider == "unifi":
        remote = await fetch_unifi_clients(firewall_url, firewall_api_key, verify_tls)
        merged.update(remote)
    return merged
