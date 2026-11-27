"""RFC1918 scope enforcement — refuse scanning outside private ranges."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Iterable


_SPLIT_RE = re.compile(r"[\s,;]+")


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(addr.is_private) and not addr.is_loopback


def parse_subnet(cidr: str) -> ipaddress.IPv4Network:
    """Parse a single IPv4 RFC1918 CIDR."""
    token = (cidr or "").strip()
    if not token:
        raise ValueError("Subnet CIDR is required")
    if any(ch in token for ch in ",;\n\t ") and len(_SPLIT_RE.split(token)) > 1:
        raise ValueError(
            "Multiple subnets detected — use parse_subnets() or pass one CIDR at a time"
        )
    network = ipaddress.ip_network(token, strict=False)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("Only IPv4 subnets are supported")
    if not network.network_address.is_private or network.is_global:
        raise ValueError("Subnet must be within RFC1918 private address space")
    if network.network_address.is_loopback:
        raise ValueError("Loopback subnets are not allowed as scan scope")
    return network


def split_subnet_tokens(spec: str | None) -> list[str]:
    if not spec:
        return []
    return [tok for tok in _SPLIT_RE.split(spec.strip()) if tok]


def parse_subnets(spec: str | list[str] | None) -> list[ipaddress.IPv4Network]:
    """Parse one or more CIDRs (comma / whitespace / semicolon separated)."""
    if spec is None:
        raise ValueError("At least one private subnet is required")
    if isinstance(spec, list):
        tokens = [str(t).strip() for t in spec if str(t).strip()]
    else:
        tokens = split_subnet_tokens(spec)
    if not tokens:
        raise ValueError("At least one private subnet is required")

    networks: list[ipaddress.IPv4Network] = []
    seen: set[str] = set()
    for token in tokens:
        net = parse_subnet(token)
        key = str(net)
        if key in seen:
            continue
        seen.add(key)
        networks.append(net)
    return networks


def normalize_subnets(spec: str | list[str] | None) -> str:
    """Validate and return a canonical comma-separated subnet list."""
    return ", ".join(str(n) for n in parse_subnets(spec))


def subnet_list(spec: str | list[str] | None) -> list[str]:
    return [str(n) for n in parse_subnets(spec)]


def ip_in_subnets(ip: str, spec: str | list[str] | None) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        networks = parse_subnets(spec)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def detect_default_subnet() -> str | None:
    """Best-effort local subnet detection via UDP connect trick + netmask guess /24."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("10.255.255.255", 1))
        ip = sock.getsockname()[0]
        sock.close()
    except OSError:
        return None
    if not is_private_ip(ip):
        return None
    network = ipaddress.ip_network(f"{ip}/24", strict=False)
    return str(network)


def hosts_in_subnet(cidr: str, limit: int = 1024) -> list[str]:
    network = parse_subnet(cidr)
    hosts: list[str] = []
    for host in network.hosts():
        hosts.append(str(host))
        if len(hosts) >= limit:
            break
    return hosts


def hosts_in_subnets(spec: str | list[str], limit_per_subnet: int = 1024) -> list[str]:
    hosts: list[str] = []
    seen: set[str] = set()
    for cidr in subnet_list(spec):
        for ip in hosts_in_subnet(cidr, limit=limit_per_subnet):
            if ip in seen:
                continue
            seen.add(ip)
            hosts.append(ip)
    return hosts


def assert_targets_in_scope(ips: Iterable[str], subnet: str | list[str]) -> None:
    networks = parse_subnets(subnet)
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        if not any(addr in net for net in networks):
            scope = ", ".join(str(n) for n in networks)
            raise ValueError(f"Target {ip} is outside configured subnet scope {scope}")
        if not is_private_ip(ip):
            raise ValueError(f"Refusing non-private target {ip}")
