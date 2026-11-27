"""Optional MQTT publisher for local brokers (roster / online state)."""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urlparse

from app.config import Settings

logger = logging.getLogger(__name__)


def _publish_paho(url: str, topic: str, payload: str) -> bool:
    try:
        import paho.mqtt.publish as publish  # type: ignore
    except ImportError:
        logger.warning("paho-mqtt not installed; MQTT publish skipped")
        return False
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 1883
    auth = None
    if parsed.username:
        auth = {"username": parsed.username, "password": parsed.password or ""}
    try:
        publish.single(
            topic,
            payload=payload,
            hostname=host,
            port=port,
            auth=auth,
            retain=False,
        )
        return True
    except Exception as exc:
        logger.warning("MQTT publish failed: %s", exc)
        return False


async def publish_roster(settings: Settings, devices: list[dict[str, Any]]) -> bool:
    url = (settings.mqtt_url or "").strip()
    if not url:
        return False
    prefix = (settings.mqtt_topic_prefix or "netscanner").strip().rstrip("/")
    body = json.dumps({"source": "netscanner", "devices": devices}, default=str)
    ok = _publish_paho(url, f"{prefix}/roster", body)
    online = [d for d in devices if d.get("online")]
    _publish_paho(
        url,
        f"{prefix}/online",
        json.dumps({"count": len(online), "ids": [d.get("id") for d in online]}, default=str),
    )
    return ok
