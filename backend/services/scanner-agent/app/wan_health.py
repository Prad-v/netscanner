"""Defensive WAN / DNS health samples (consented check targets only)."""

from __future__ import annotations

import asyncio
import logging
import socket
import time
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.models import WanSample, utcnow

logger = logging.getLogger(__name__)


async def _dns_ok(name: str) -> bool:
    try:
        await asyncio.get_running_loop().run_in_executor(
            None, lambda: socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
        )
        return True
    except OSError:
        return False


async def _latency_ms(host: str) -> float | None:
    """HTTPS HEAD latency to host (IP or hostname)."""
    url = host if host.startswith("http") else f"https://{host}/"
    try:
        start = time.perf_counter()
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
            await client.head(url)
        return round((time.perf_counter() - start) * 1000, 1)
    except Exception:
        # Fallback: TCP connect to 443
        try:
            start = time.perf_counter()

            def _connect() -> None:
                with socket.create_connection((host, 443), timeout=3.0):
                    return None

            await asyncio.get_running_loop().run_in_executor(None, _connect)
            return round((time.perf_counter() - start) * 1000, 1)
        except OSError as exc:
            logger.debug("wan latency failed: %s", exc)
            return None


async def sample_wan(session: AsyncSession, settings: Settings) -> WanSample:
    dns_name = (settings.wan_check_dns or "dns.google").strip()
    host = (settings.wan_check_host or "1.1.1.1").strip()
    dns_ok = await _dns_ok(dns_name)
    latency = await _latency_ms(host)
    wan_up = latency is not None
    detail = f"dns={dns_name}:{dns_ok}; host={host}; latency_ms={latency}"
    row = WanSample(
        sampled_at=utcnow(),
        wan_up=wan_up,
        dns_ok=dns_ok,
        latency_ms=latency,
        detail=detail,
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


async def latest_wan(session: AsyncSession) -> dict[str, Any] | None:
    row = (
        await session.execute(select(WanSample).order_by(WanSample.sampled_at.desc()).limit(1))
    ).scalar_one_or_none()
    if not row:
        return None
    return {
        "wan_up": row.wan_up,
        "dns_ok": row.dns_ok,
        "wan_latency_ms": row.latency_ms,
        "sampled_at": row.sampled_at.isoformat() + "Z" if row.sampled_at else None,
        "detail": row.detail,
    }
