"""Defensive device troubleshooting tools (ping / traceroute / Wake-on-LAN)."""

from __future__ import annotations

import asyncio
import logging
import platform
import re
import socket
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class ToolResult:
    ok: bool
    tool: str
    target: str
    output: str
    summary: str


def _is_private_ip(ip: str) -> bool:
    try:
        parts = [int(x) for x in ip.split(".")]
        if len(parts) != 4:
            return False
        if parts[0] == 10:
            return True
        if parts[0] == 192 and parts[1] == 168:
            return True
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
        return False
    except ValueError:
        return False


def _normalize_mac(mac: str) -> bytes:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(cleaned) != 12:
        raise ValueError("MAC must be 6 octets")
    return bytes.fromhex(cleaned)


async def ping_host(ip: str, count: int = 3) -> ToolResult:
    if not _is_private_ip(ip):
        return ToolResult(False, "ping", ip, "", "Refusing non-private target")
    count = max(1, min(count, 5))
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", str(count), ip]
    elif system == "darwin":
        cmd = ["ping", "-c", str(count), "-W", "1000", ip]
    else:
        cmd = ["ping", "-c", str(count), "-W", "1", ip]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=12)
        text = out.decode(errors="ignore")
        ok = proc.returncode == 0
        summary = "Reachable" if ok else "Unreachable / timed out"
        return ToolResult(ok, "ping", ip, text[-4000:], summary)
    except Exception as exc:
        return ToolResult(False, "ping", ip, str(exc), "Ping failed")


async def traceroute_host(ip: str, max_hops: int = 15) -> ToolResult:
    if not _is_private_ip(ip):
        return ToolResult(False, "traceroute", ip, "", "Refusing non-private target")
    max_hops = max(3, min(max_hops, 20))
    system = platform.system().lower()
    if system == "windows":
        cmd = ["tracert", "-h", str(max_hops), "-w", "1000", ip]
    elif system == "darwin":
        cmd = ["traceroute", "-m", str(max_hops), "-w", "1", ip]
    else:
        cmd = ["traceroute", "-m", str(max_hops), "-w", "1", ip]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=45)
        text = out.decode(errors="ignore")
        return ToolResult(True, "traceroute", ip, text[-6000:], "Traceroute finished")
    except FileNotFoundError:
        return ToolResult(False, "traceroute", ip, "", "traceroute not installed in agent image")
    except Exception as exc:
        return ToolResult(False, "traceroute", ip, str(exc), "Traceroute failed")


async def wake_on_lan(mac: str, broadcast: str = "255.255.255.255") -> ToolResult:
    """Send a standard magic packet (defensive power-on for owned devices)."""
    try:
        mac_bytes = _normalize_mac(mac)
    except ValueError as exc:
        return ToolResult(False, "wol", mac, "", str(exc))
    packet = b"\xff" * 6 + mac_bytes * 16
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast, 9))
        sock.sendto(packet, (broadcast, 7))
        sock.close()
        return ToolResult(True, "wol", mac, f"Magic packet sent to {broadcast}:9/7", "Wake-on-LAN packet sent")
    except Exception as exc:
        logger.exception("wol failed")
        return ToolResult(False, "wol", mac, str(exc), "Wake-on-LAN failed")
