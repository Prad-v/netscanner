"""High-level Wi‑Fi security checklist — defensive hints only."""

from __future__ import annotations

from dataclasses import dataclass

from app.config import Settings


@dataclass
class WifiCheck:
    id: str
    title: str
    status: str  # ok|warn|fail|unknown
    detail: str
    action: str


def build_wifi_checklist(settings: Settings) -> list[WifiCheck]:
    ssid = (settings.wifi_ssid or "").strip() or "unknown"
    sec = (settings.wifi_security or "unknown").strip().lower()
    checks: list[WifiCheck] = []

    if sec in {"wpa3", "wpa2", "wpa2-psk", "wpa3-sae"}:
        status = "ok"
        detail = f"Reported encryption: {sec}"
        action = "Keep WPA2/WPA3; avoid legacy WEP/WPA."
    elif sec in {"wpa", "wep", "open", "none"}:
        status = "fail"
        detail = f"Weak or open Wi‑Fi reported: {sec}"
        action = "Upgrade router to WPA2/WPA3-Personal and rotate the passphrase."
    else:
        status = "unknown"
        detail = "Encryption not auto-detected (set NETSCANNER_WIFI_SECURITY or check router UI)."
        action = "Confirm WPA2/WPA3 in your router wireless settings."

    checks.append(
        WifiCheck(
            id="encryption",
            title="Wi‑Fi encryption",
            status=status,
            detail=detail,
            action=action,
        )
    )
    checks.append(
        WifiCheck(
            id="ssid",
            title="Network identity",
            status="ok" if ssid != "unknown" else "unknown",
            detail=f"SSID hint: {ssid}",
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
    checks.append(
        WifiCheck(
            id="guest",
            title="Guest / IoT segregation",
            status="unknown",
            detail="Guest network presence is not auto-detected.",
            action="Put IoT on a guest/VLAN; keep laptops/phones on the trusted LAN.",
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
