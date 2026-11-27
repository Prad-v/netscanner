"""Explainable risk scoring for home-network visibility."""

from __future__ import annotations

SEVERITY_WEIGHT = {
    "info": 1.0,
    "low": 2.0,
    "medium": 4.0,
    "high": 8.0,
    "critical": 12.0,
}


def score_device(*, is_trusted: bool, is_known: bool, severities: list[str]) -> float:
    base = 0.0
    if not is_known:
        base += 5.0
    if not is_trusted and not is_known:
        base += 3.0
    for sev in severities:
        base += SEVERITY_WEIGHT.get(sev, 1.0)
    return round(min(base, 100.0), 1)


def finding_for_unknown_device(hostname: str | None, ip: str) -> tuple[str, str, str, str]:
    title = "Unknown device on home network"
    detail = f"New device {hostname or 'unnamed'} ({ip}) was observed. Label it as trusted or quarantine."
    action = "Confirm ownership; if unknown, quarantine via firewall / IoT VLAN."
    return title, detail, "high", action


def finding_for_exposure(hostname: str | None, ip: str, port: int, service: str, hint: str, severity: str):
    title = f"Exposed service: {service}/{port} on {hostname or ip}"
    detail = f"{ip} accepts TCP connections on port {port} ({service})."
    action = hint
    return title, detail, severity, action
