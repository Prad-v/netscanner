"""Defensive TCP connect exposure inventory — no banners exploited, no payloads."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

from app.exposure_catalog import HOME_TCP_PORTS, PortProfile, profile_for
from app.network_scope import assert_targets_in_scope, is_private_ip

logger = logging.getLogger(__name__)


@dataclass
class OpenPort:
    ip: str
    port: int
    protocol: str
    profile: PortProfile


async def tcp_connect_open(ip: str, port: int, timeout: float) -> bool:
    try:
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def inventory_host(
    ip: str,
    subnet: str,
    timeout: float = 1.0,
    concurrency: int = 32,
    ports: tuple[PortProfile, ...] | None = None,
) -> list[OpenPort]:
    if not is_private_ip(ip):
        raise ValueError(f"Refusing non-private IP {ip}")
    assert_targets_in_scope([ip], subnet)

    profiles = ports or HOME_TCP_PORTS
    sem = asyncio.Semaphore(concurrency)
    found: list[OpenPort] = []

    async def probe(profile: PortProfile) -> None:
        async with sem:
            if await tcp_connect_open(ip, profile.port, timeout):
                found.append(
                    OpenPort(ip=ip, port=profile.port, protocol="tcp", profile=profile_for(profile.port))
                )

    await asyncio.gather(*(probe(p) for p in profiles))
    return found


async def inventory_hosts(
    ips: list[str],
    subnet: str,
    timeout: float = 1.0,
    concurrency: int = 32,
) -> list[OpenPort]:
    results: list[OpenPort] = []
    for ip in ips:
        try:
            results.extend(
                await inventory_host(ip, subnet=subnet, timeout=timeout, concurrency=concurrency)
            )
        except Exception as exc:
            logger.debug("exposure skip %s: %s", ip, exc)
    return results
