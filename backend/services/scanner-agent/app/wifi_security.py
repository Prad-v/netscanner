"""High-level Wi‑Fi security checklist — defensive hints only."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.config import Settings
from app.wifi_detect import WifiStatus, normalize_security


@dataclass
class WifiCheck:
    id: str
    title: str
    status: str  # ok|warn|fail|unknown
    detail: str
    action: str


def build_wifi_checklist(
    settings: Settings,
    *,
    wifi: WifiStatus | None = None,
    wireless_stats: dict[str, Any] | None = None,
) -> list[WifiCheck]:
    stats = wireless_stats or {}
    status = wifi or getattr(settings, "_wifi_status", None)

    ssid = ""
    sec = "unknown"
    channel = None
    band = None
    source = "env"

    if status and isinstance(status, WifiStatus):
        ssid = (status.ssid or "").strip()
        sec = normalize_security(status.security)
        channel = status.channel
        band = status.band
        source = status.source or "host"
    if not ssid:
        ssid = (settings.wifi_ssid or "").strip() or "unknown"
    if sec == "unknown":
        sec = normalize_security(settings.wifi_security or "unknown")

    checks: list[WifiCheck] = []

    if sec in {"wpa3", "wpa2", "wpa2-psk", "wpa3-sae"}:
        enc_status = "ok"
        detail = f"Reported encryption: {sec} (source={source})"
        action = "Keep WPA2/WPA3; avoid legacy WEP/WPA."
    elif sec in {"wpa", "wep", "open", "none"}:
        enc_status = "fail"
        detail = f"Weak or open Wi‑Fi reported: {sec}"
        action = "Upgrade router to WPA2/WPA3-Personal and rotate the passphrase."
    else:
        enc_status = "unknown"
        detail = "Encryption not auto-detected (live status, NETSCANNER_WIFI_SECURITY, or router UI)."
        action = "Confirm WPA2/WPA3 in your router wireless settings."

    checks.append(
        WifiCheck(
            id="encryption",
            title="Wi‑Fi encryption",
            status=enc_status,
            detail=detail,
            action=action,
        )
    )

    live_bits = []
    if channel is not None:
        live_bits.append(f"ch {channel}")
    if band:
        live_bits.append(f"{band} GHz" if band != "2.4" else "2.4 GHz")
    ssid_detail = f"SSID: {ssid}"
    if live_bits:
        ssid_detail += f" · {' · '.join(live_bits)}"
    if status and status.bssid:
        ssid_detail += f" · BSSID {status.bssid}"

    checks.append(
        WifiCheck(
            id="ssid",
            title="Network identity",
            status="ok" if ssid != "unknown" else "unknown",
            detail=ssid_detail,
            action="Prefer a non-identifying SSID; disable WPS if your router exposes it.",
        )
    )
    checks.append(
        WifiCheck(
            id="wps",
            title="WPS",
            status="unknown",
            detail="WPS status is not probed from the agent (router-admin only).",
            action="Disable WPS / QSS on the AP to reduce PIN brute-force risk.",
        )
    )

    guest_ssids = {
        s.strip().lower()
        for s in (getattr(settings, "wifi_guest_ssids", "") or "").split(",")
        if s.strip()
    }
    guest_clients = int(stats.get("guest_wireless_count") or 0)
    wireless_count = int(stats.get("wireless_count") or 0)
    if guest_ssids:
        guest_status = "ok" if guest_clients >= 0 else "unknown"
        guest_detail = (
            f"Guest SSIDs configured: {', '.join(sorted(guest_ssids))}. "
            f"{guest_clients} online client(s) on guest SSIDs; {wireless_count} wireless total."
        )
        guest_action = "Keep IoT on guest/VLAN; keep phones/laptops on the trusted LAN."
    else:
        guest_status = "unknown"
        guest_detail = "Guest network presence is not auto-detected (set NETSCANNER_WIFI_GUEST_SSIDS)."
        guest_action = "Put IoT on a guest/VLAN; keep laptops/phones on the trusted LAN."

    checks.append(
        WifiCheck(
            id="guest",
            title="Guest / IoT segregation",
            status=guest_status,
            detail=guest_detail,
            action=guest_action,
        )
    )
    checks.append(
        WifiCheck(
            id="admin",
            title="Router admin surface",
            status="unknown",
            detail="Confirm the router admin UI is not exposed to WAN.",
            action="Disable remote admin; use unique admin password; keep firmware updated.",
        )
    )

    unknown_wireless = int(stats.get("unknown_wireless_count") or 0)
    if wireless_count or unknown_wireless:
        unk_status = "fail" if unknown_wireless else "ok"
        unk_detail = f"{unknown_wireless} unknown wireless client(s) online ({wireless_count} wireless total)."
        unk_action = "Review unknown clients: Trust, Guest, or Block from the device drawer."
    else:
        unk_status = "unknown"
        unk_detail = "No wireless client metadata yet (needs UniFi/OPNsense inventory or live association)."
        unk_action = "Enable router inventory or run discovery on the LAN agent host."
    checks.append(
        WifiCheck(
            id="unknown_wireless",
            title="Unknown wireless clients",
            status=unk_status,
            detail=unk_detail,
            action=unk_action,
        )
    )

    ap_count = int(stats.get("ap_count") or 0)
    ap_online = int(stats.get("ap_online") or 0)
    if ap_count:
        checks.append(
            WifiCheck(
                id="access_points",
                title="Access points",
                status="ok" if ap_online == ap_count else "warn",
                detail=f"{ap_online}/{ap_count} AP(s) online (controller inventory).",
                action="Investigate offline APs in the UniFi / controller UI.",
            )
        )
    else:
        checks.append(
            WifiCheck(
                id="access_points",
                title="Access points",
                status="unknown",
                detail="No AP inventory yet (configure UniFi firewall provider).",
                action="Set NETSCANNER_FIREWALL_PROVIDER=unifi with URL/API key for AP inventory.",
            )
        )

    wan_up = getattr(settings, "_wan_up_hint", None)
    dns_ok = getattr(settings, "_dns_ok_hint", None)
    latency = getattr(settings, "_wan_latency_hint", None)
    if wan_up is None:
        checks.append(
            WifiCheck(
                id="wan",
                title="Internet / WAN",
                status="unknown",
                detail="No WAN sample yet (runs with the monitor loop).",
                action="Wait for the next monitor cycle or open Health.",
            )
        )
    else:
        checks.append(
            WifiCheck(
                id="wan",
                title="Internet / WAN",
                status="ok" if wan_up and dns_ok else "fail",
                detail=f"wan_up={wan_up} dns_ok={dns_ok} latency_ms={latency}",
                action="If WAN is down, check modem/router uplink and DNS settings.",
            )
        )
    return checks
