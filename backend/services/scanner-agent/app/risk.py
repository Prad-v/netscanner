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


def anomaly_score_device(
    *,
    is_trusted: bool,
    is_known: bool,
    online: bool,
    open_ports: list[int],
    baseline_ports: set[int] | None,
    severities: list[str],
    identity_confidence: float = 1.0,
) -> float:
    """Roster / port-drift anomaly score (0–100) for IDS-lite triage."""
    score = 0.0
    if not is_known:
        score += 25.0
    if not is_trusted and is_known:
        score += 8.0
    if identity_confidence < 0.7:
        score += 12.0
    if baseline_ports is not None:
        drift = set(open_ports) - baseline_ports
        score += min(40.0, 10.0 * len(drift))
    elif is_trusted and open_ports:
        score += 5.0  # trusted but no baseline yet
    for sev in severities:
        if sev in {"high", "critical"}:
            score += SEVERITY_WEIGHT.get(sev, 1.0)
    if not online and is_trusted:
        score += 2.0
    return round(min(score, 100.0), 1)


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


def finding_for_port_drift(
    label: str,
    ip: str,
    port: int,
    service: str,
    severity: str,
    *,
    reopened: bool = False,
) -> tuple[str, str, str, str]:
    verb = "reopened" if reopened else "new"
    title = f"Port drift on trusted device: {service}/{port}"
    detail = (
        f"Trusted device {label} ({ip}) shows a {verb} open port {port}/{service}. "
        "This can indicate malware, a new service, or lateral movement."
    )
    action = "Confirm the service is expected; otherwise Pause/Quarantine the device and investigate."
    sev = severity if severity in {"high", "critical"} else "high"
    return title, detail, sev, action


def finding_for_arp_conflict(ip: str, macs: list[str]) -> tuple[str, str, str, str]:
    title = f"ARP conflict / multiple MACs for {ip}"
    detail = f"Neighbor table lists multiple MACs for {ip}: {', '.join(macs)}."
    action = "Check for IP conflict or ARP spoofing; quarantine unknown MACs."
    return title, detail, "critical", action


def finding_for_rogue_dhcp(label: str, ip: str) -> tuple[str, str, str, str]:
    title = f"Unexpected DHCP-like listener on {ip}"
    detail = (
        f"{label} ({ip}) appears to accept connections on TCP/67. "
        "Home DHCP is usually only the router — verify this is not a rogue server."
    )
    action = "Confirm role; if unexpected, block/quarantine and check LAN DHCP settings."
    return title, detail, "high", action


def finding_for_dns_anomaly(resolver: str) -> tuple[str, str, str, str]:
    title = "DNS resolution failure"
    detail = f"WAN DNS check for {resolver} failed — possible outage or DNS hijack/filter."
    action = "Verify router DNS (prefer known resolvers); check modem uplink."
    return title, detail, "high", action
