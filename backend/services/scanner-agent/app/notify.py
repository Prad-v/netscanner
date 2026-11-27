"""Optional webhook notifications for join / leave / online events."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.config import Settings

logger = logging.getLogger(__name__)


async def notify_event(
    settings: Settings,
    *,
    event_type: str,
    message: str,
    severity: str = "info",
    device: dict[str, Any] | None = None,
) -> None:
    url = (settings.notify_webhook_url or "").strip()
    if not url:
        return
    payload = {
        "source": "netscanner",
        "event_type": event_type,
        "message": message,
        "severity": severity,
        "device": device or {},
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code >= 400:
                logger.warning("notify webhook HTTP %s: %s", resp.status_code, resp.text[:200])
    except Exception as exc:
        logger.warning("notify webhook failed: %s", exc)
