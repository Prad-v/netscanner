"""Device discovery — ARP neighbors, reachability sweep, optional demo mode.

Defensive visibility only; does not attempt authentication or exploitation.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import platform
import re
import socket
from dataclasses import dataclass
from datetime import datetime

from app.network_scope import hosts_in_subnet, is_private_ip, parse_subnet
from app.oui import vendor_from_mac as oui_vendor_from_mac

logger = logging.getLogger(__name__)

ARP_LINE_RE = re.compile(
    r"(?P<ip>\d+\.\d+\.\d+\.\d+).+?(?P<mac>(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2})"
)

# Ports commonly open on home devices — used only for liveness, not exploitation.
LIVENESS_PORTS = (80, 443, 22, 445, 548, 8080, 8443, 5000, 5357, 62078)


@dataclass
class DiscoveredHost:
    ip: str
    mac: str
    hostname: str | None = None
    vendor: str | None = None
    brand: str | None = None
    model: str | None = None
    device_type: str | None = None
    os_guess: str | None = None
    protocols: str | None = None
    enrichment: str | None = None
    source: str = "arp"


def normalize_mac(mac: str) -> str:
    cleaned = mac.replace("-", ":").lower()
    parts = [p for p in cleaned.split(":") if p != ""]
    if len(parts) != 6:
        return cleaned
    return ":".join(p.zfill(2) for p in parts)


def vendor_from_mac(mac: str) -> str | None:
    """Resolve manufacturer from MAC (OUI / manuf database)."""
    # Keep demo MAC recognizable in force_demo fixtures.
    if normalize_mac(mac).startswith("00:1a:2b"):
        return "Demo Vendor"
    return oui_vendor_from_mac(mac)


async def resolve_hostname(ip: str) -> str | None:
    try:
        result = await asyncio.to_thread(socket.gethostbyaddr, ip)
        if isinstance(result, tuple):
            return result[0]
        return None
    except (socket.herror, socket.gaierror, OSError):
        return None


async def _run(cmd: list[str]) -> str:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    out, _ = await proc.communicate()
    return out.decode(errors="ignore")


async def read_arp_table() -> list[DiscoveredHost]:
    hosts: list[DiscoveredHost] = []
    system = platform.system().lower()
    if system == "linux":
        output = await _run(["ip", "neigh", "show"])
        for line in output.splitlines():
            parts = line.split()
            if len(parts) < 5 or "lladdr" not in parts:
                continue
            ip = parts[0]
            mac = parts[parts.index("lladdr") + 1]
            if not is_private_ip(ip):
                continue
            hosts.append(
                DiscoveredHost(
                    ip=ip,
                    mac=normalize_mac(mac),
                    vendor=vendor_from_mac(mac),
                    source="ip-neigh",
                )
            )
    else:
        output = await _run(["arp", "-an"])
        for line in output.splitlines():
            match = ARP_LINE_RE.search(line)
            if not match:
                continue
            ip = match.group("ip")
            mac = normalize_mac(match.group("mac"))
            if not is_private_ip(ip):
                continue
            hosts.append(DiscoveredHost(ip=ip, mac=mac, vendor=vendor_from_mac(mac), source="arp"))
    return hosts


async def tcp_ping(ip: str, port: int = 80, timeout: float = 0.35) -> bool:
    try:
        conn = asyncio.open_connection(ip, port)
        _reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def icmp_ping(ip: str, timeout: float = 0.4) -> bool:
    count_flag = "-c" if platform.system().lower() != "windows" else "-n"
    wait_flag = "-W" if platform.system().lower() == "linux" else "-t"
    wait_val = "1"
    try:
        proc = await asyncio.create_subprocess_exec(
            "ping",
            count_flag,
            "1",
            wait_flag,
            wait_val,
            ip,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(proc.wait(), timeout=timeout + 0.3)
        except asyncio.TimeoutError:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    await proc.wait()
                except Exception:
                    pass
            return False
        return proc.returncode == 0
    except FileNotFoundError:
        return False
    except ProcessLookupError:
        return False


async def host_is_alive(ip: str) -> bool:
    if await icmp_ping(ip):
        return True
    for port in LIVENESS_PORTS:
        if await tcp_ping(ip, port):
            return True
    return False


async def sweep_subnet(subnet: str, concurrency: int = 64) -> list[str]:
    """Fing-style reachability probe across the private /24."""
    parse_subnet(subnet)
    ips = hosts_in_subnet(subnet, limit=256)
    sem = asyncio.Semaphore(concurrency)
    alive: list[str] = []

    async def check(ip: str) -> None:
        async with sem:
            if await host_is_alive(ip):
                alive.append(ip)

    await asyncio.gather(*(check(ip) for ip in ips))
    return alive


def synthetic_demo_hosts(subnet: str) -> list[DiscoveredHost]:
    """Deterministic demo hosts for CI only.

    MACs embed the subnet tag so multi-subnet demo runs do not collide on Device.mac.
    """
    network = parse_subnet(subnet)
    base = int(network.network_address) + 10
    tag = (int(network.network_address) >> 8) & 0xFFFF
    t0 = (tag >> 8) & 0xFF
    t1 = tag & 0xFF
    samples = [
        (0, f"02:{t0:02x}:{t1:02x}:00:00:01", "router.home", "Demo Vendor"),
        (1, f"02:{t0:02x}:{t1:02x}:00:11:22", "iphone.home", "Apple"),
        (2, f"02:{t0:02x}:{t1:02x}:00:00:aa", "pi-hole.home", "Raspberry Pi"),
        (3, f"02:{t0:02x}:{t1:02x}:00:00:bb", "nas.home", "VMware"),
        (4, f"02:{t0:02x}:{t1:02x}:11:22:33", "cam-front.home", "Raspberry Pi"),
    ]
    hosts: list[DiscoveredHost] = []
    for offset, mac, hostname, vendor in samples:
        ip = str(ipaddress.IPv4Address(base + offset))
        if not is_private_ip(ip):
            continue
        hosts.append(
            DiscoveredHost(ip=ip, mac=mac, hostname=hostname, vendor=vendor, source="demo")
        )
    return hosts


def _placeholder_mac(ip: str) -> str:
    last = int(ip.split(".")[-1])
    return f"02:00:00:00:{last:02x}:01"


async def discover_devices(
    subnet: str,
    allow_demo_fallback: bool = False,
    *,
    force_demo: bool = False,
    skip_sweep: bool = False,
) -> list[DiscoveredHost]:
    """Discover hosts on a single CIDR."""
    network = parse_subnet(subnet)

    if force_demo:
        logger.info("force_demo enabled — using synthetic hosts")
        return synthetic_demo_hosts(subnet)

    by_ip: dict[str, DiscoveredHost] = {}

    for h in await read_arp_table():
        if ipaddress.ip_address(h.ip) in network:
            by_ip[h.ip] = h

    if not skip_sweep:
        logger.info("Reachability sweep on %s", subnet)
        alive = await sweep_subnet(subnet, concurrency=64)
        for ip in alive:
            if ip not in by_ip:
                by_ip[ip] = DiscoveredHost(ip=ip, mac=_placeholder_mac(ip), source="sweep")
        # Re-read ARP after probes (neighbors often appear post-ping).
        for h in await read_arp_table():
            if ipaddress.ip_address(h.ip) not in network:
                continue
            prev = by_ip.get(h.ip)
            if prev is None or prev.mac.startswith("02:00:00"):
                by_ip[h.ip] = h
            elif not h.hostname and prev.hostname:
                h.hostname = prev.hostname
                by_ip[h.ip] = h

    hosts = list(by_ip.values())

    for h in hosts[:80]:
        if not h.hostname:
            h.hostname = await resolve_hostname(h.ip)
        if not h.vendor:
            h.vendor = vendor_from_mac(h.mac)

    if not hosts and allow_demo_fallback:
        logger.warning("No LAN neighbors visible; using synthetic demo hosts")
        hosts = synthetic_demo_hosts(subnet)

    logger.info("Discovery found %s host(s) on %s", len(hosts), subnet)
    return hosts


async def discover_devices_multi(
    subnets: list[str],
    allow_demo_fallback: bool = False,
    *,
    force_demo: bool = False,
    skip_sweep: bool = False,
) -> list[DiscoveredHost]:
    """Discover across multiple CIDRs and merge by IP."""
    if not subnets:
        raise ValueError("At least one subnet is required")
    by_ip: dict[str, DiscoveredHost] = {}
    for cidr in subnets:
        hosts = await discover_devices(
            cidr,
            allow_demo_fallback=allow_demo_fallback,
            force_demo=force_demo,
            skip_sweep=skip_sweep,
        )
        for host in hosts:
            prev = by_ip.get(host.ip)
            if prev is None:
                by_ip[host.ip] = host
                continue
            # Prefer real MACs / richer hostnames when merging overlapping scopes.
            if host.mac and (not host.mac.startswith("02:00:00") or prev.mac.startswith("02:00:00")):
                prev.mac = host.mac
            if host.hostname and not prev.hostname:
                prev.hostname = host.hostname
            if host.vendor and not prev.vendor:
                prev.vendor = host.vendor
            if host.source and prev.source in {"sweep", "demo"}:
                prev.source = host.source
    merged = list(by_ip.values())
    logger.info(
        "Multi-subnet discovery found %s host(s) across %s subnet(s)",
        len(merged),
        len(subnets),
    )
    return merged


def now_utc() -> datetime:
    return datetime.utcnow()
