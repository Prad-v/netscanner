"""Access-point inventory from UniFi (own controller only)."""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from typing import Any

import httpx

logger = logging.getLogger(__name__)


@dataclass
class AccessPointInfo:
    ap_id: str
    name: str | None = None
    mac: str | None = None
    model: str | None = None
    ip: str | None = None
    adopted: bool | None = None
    state: str | None = None
    clients: int | None = None
    radios: list[dict[str, Any]] | None = None
    source: str = "unifi"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d


async def fetch_unifi_access_points(
    base_url: str,
    api_key: str,
    verify_tls: bool = True,
) -> list[AccessPointInfo]:
    if not base_url or not api_key:
        return []
    headers = {"X-API-KEY": api_key, "Accept": "application/json"}
    paths = [
        "/proxy/network/api/s/default/stat/device",
        "/api/s/default/stat/device",
    ]
    payload = None
    try:
        async with httpx.AsyncClient(verify=verify_tls, timeout=12.0) as client:
            for path in paths:
                resp = await client.get(f"{base_url.rstrip('/')}{path}", headers=headers)
                if resp.status_code < 400:
                    payload = resp.json()
                    break
    except Exception as exc:
        logger.debug("UniFi AP fetch failed: %s", exc)
        return []
    if payload is None:
        return []

    rows = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(rows, list):
        return []

    out: list[AccessPointInfo] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        dtype = str(row.get("type") or row.get("device_type") or "").lower()
        model = str(row.get("model") or row.get("model_in_lts") or "")
        # UniFi APs: type uap, or model starts with UAP/U6/U7/UX
        is_ap = dtype in {"uap", "ap"} or model.upper().startswith(("UAP", "U6", "U7", "UX", "UDM"))
        if not is_ap and "essid" not in str(row.get("radio_table") or ""):
            # Skip pure switches/gateways without radios
            radio_table = row.get("radio_table") or row.get("radios")
            if not radio_table:
                continue
        mac = str(row.get("mac") or "").strip().lower() or None
        ap_id = str(row.get("_id") or row.get("device_id") or mac or "").strip()
        if not ap_id:
            continue
        radios: list[dict[str, Any]] = []
        for radio in row.get("radio_table") or row.get("radios") or []:
            if not isinstance(radio, dict):
                continue
            radios.append(
                {
                    "radio": radio.get("radio") or radio.get("name"),
                    "channel": radio.get("channel") or radio.get("channel_"),
                    "tx_power": radio.get("tx_power") or radio.get("tx_power_mode"),
                    "ht": radio.get("ht"),
                    "essid": radio.get("essid") or radio.get("ssid"),
                }
            )
        num_sta = row.get("num_sta") or row.get("user-num_sta") or row.get("client_count")
        try:
            clients = int(num_sta) if num_sta is not None else None
        except (TypeError, ValueError):
            clients = None
        state_raw = row.get("state")
        state = str(state_raw) if state_raw is not None else None
        if state == "1":
            state = "online"
        elif state == "0":
            state = "offline"
        out.append(
            AccessPointInfo(
                ap_id=ap_id,
                name=str(row.get("name") or row.get("hostname") or "").strip() or None,
                mac=mac,
                model=model or None,
                ip=str(row.get("ip") or "").strip() or None,
                adopted=bool(row.get("adopted")) if "adopted" in row else None,
                state=state,
                clients=clients,
                radios=radios or None,
                source="unifi",
            )
        )
    logger.info("UniFi AP inventory: %d access point(s)", len(out))
    return out


async def fetch_access_points(
    *,
    provider: str,
    firewall_url: str = "",
    firewall_api_key: str = "",
    verify_tls: bool = True,
) -> list[AccessPointInfo]:
    provider = (provider or "mock").lower().strip()
    if provider == "unifi":
        return await fetch_unifi_access_points(firewall_url, firewall_api_key, verify_tls)
    # OPNsense does not expose a standard AP list in the same way; return empty.
    return []
