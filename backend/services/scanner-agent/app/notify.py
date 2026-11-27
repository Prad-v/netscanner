"""Optional webhook notifications for join / leave / online / report events."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from app.config import Settings

logger = logging.getLogger(__name__)


def _in_quiet_hours(settings: Settings, now: datetime | None = None) -> bool:
    start = int(getattr(settings, "notify_quiet_start_hour", -1))
    end = int(getattr(settings, "notify_quiet_end_hour", -1))
    if start < 0 or end < 0:
        return False
    hour = (now or datetime.now(timezone.utc)).hour
    if start == end:
        return False
    if start < end:
        return start <= hour < end
    # wraps midnight
    return hour >= start or hour < end


def _is_ntfy(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return "ntfy" in host or host.endswith("ntfy.sh")


def sign_payload(secret: str, body: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


async def notify_event(
    settings: Settings,
    *,
    event_type: str,
    message: str,
    severity: str = "info",
    device: dict[str, Any] | None = None,
    force: bool = False,
) -> None:
    url = (getattr(settings, "notify_webhook_url", None) or "").strip()
    if not url:
        return

    if not force and _in_quiet_hours(settings) and severity not in {"critical", "high"}:
        logger.debug("notify suppressed (quiet hours): %s", event_type)
        return

    if not force and getattr(settings, "notify_unknown_only", False):
        if event_type not in {"device_joined", "health_report"} and not (
            device and device.get("is_known") is False
        ):
            if event_type in {"device_online", "device_offline"}:
                return

    if device and device.get("alert_muted"):
        logger.debug("notify suppressed (device muted): %s", event_type)
        return

    payload = {
        "source": "netscanner",
        "event_type": event_type,
        "message": message,
        "severity": severity,
        "device": device or {},
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    body = json.dumps(payload, default=str).encode("utf-8")
    headers: dict[str, str] = {"Content-Type": "application/json"}
    secret = (getattr(settings, "webhook_secret", None) or "").strip()
    if secret:
        headers["X-NetScanner-Signature"] = sign_payload(secret, body)

    if _is_ntfy(url):
        # ntfy prefers plain body + title headers; still send JSON for generic hooks
        priority = {"critical": "5", "high": "4", "medium": "3", "low": "2", "info": "2"}.get(
            severity, "3"
        )
        headers.update(
            {
                "Title": f"NetScanner · {event_type}",
                "Priority": priority,
                "Tags": "house,warning" if severity in {"high", "critical"} else "house",
            }
        )

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, content=body, headers=headers)
            if resp.status_code >= 400:
                logger.warning("notify webhook HTTP %s: %s", resp.status_code, resp.text[:200])
    except Exception as exc:
        logger.warning("notify webhook failed: %s", exc)
