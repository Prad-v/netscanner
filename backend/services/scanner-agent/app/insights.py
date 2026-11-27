"""Network pulse / quick-insight helpers for the home dashboard."""

from __future__ import annotations

from typing import Any


def network_pulse(overview: dict[str, Any]) -> dict[str, Any]:
    """Derive a healthy / attention / risk pulse from overview counters.

    Pure function — safe for unit tests and for attaching to ``/overview``.
    """
    unknown = int(overview.get("unknown_count") or 0)
    findings = int(overview.get("open_findings") or 0)
    exposures = int(overview.get("high_risk_exposures") or 0)
    ids_n = int(overview.get("ids_open_findings") or 0)
    anomaly = int(overview.get("high_anomaly_count") or 0)
    online = int(overview.get("online_count") or 0)
    total = int(overview.get("device_count") or 0)
    wan_up = overview.get("wan_up")
    dns_ok = overview.get("dns_ok")
    scanning = bool(overview.get("scanning_enabled"))

    if not scanning:
        return {
            "level": "attention",
            "label": "Consent needed",
            "summary": "Confirm you own this network to enable live scanning.",
            "attention_count": 1,
        }

    risk_hits = 0
    attention_hits = 0
    bits: list[str] = []

    if exposures > 0:
        risk_hits += exposures
        bits.append(f"{exposures} high-risk port{'s' if exposures != 1 else ''}")
    if ids_n > 0:
        risk_hits += ids_n
        bits.append(f"{ids_n} IDS signal{'s' if ids_n != 1 else ''}")
    if findings > 0:
        attention_hits += findings
        bits.append(f"{findings} open finding{'s' if findings != 1 else ''}")
    if unknown > 0:
        attention_hits += unknown
        bits.append(f"{unknown} unknown device{'s' if unknown != 1 else ''}")
    if anomaly > 0:
        attention_hits += anomaly
        bits.append(f"{anomaly} elevated anomal{'ies' if anomaly != 1 else 'y'}")
    if wan_up is False:
        risk_hits += 1
        bits.append("WAN down")
    elif dns_ok is False:
        attention_hits += 1
        bits.append("DNS check failed")

    if risk_hits > 0:
        level = "risk"
        label = "Needs attention"
        if exposures or ids_n or wan_up is False:
            label = "Elevated risk"
    elif attention_hits > 0:
        level = "attention"
        label = "Attention"
    else:
        level = "healthy"
        label = "Healthy"

    if level == "healthy":
        summary = (
            f"{online} of {total} devices online · no open findings or high-risk ports"
            if total
            else "No devices inventoried yet — run Discover"
        )
    else:
        summary = " · ".join(bits[:4]) if bits else "Review devices and findings"

    return {
        "level": level,
        "label": label,
        "summary": summary,
        "attention_count": risk_hits + attention_hits,
    }


def attention_items(overview: dict[str, Any], *, limit: int = 6) -> list[dict[str, str]]:
    """Build short actionable rows for the Needs attention panel."""
    items: list[dict[str, str]] = []
    unknown = int(overview.get("unknown_count") or 0)
    findings = int(overview.get("open_findings") or 0)
    exposures = int(overview.get("high_risk_exposures") or 0)
    ids_n = int(overview.get("ids_open_findings") or 0)
    anomaly = int(overview.get("high_anomaly_count") or 0)
    wan_up = overview.get("wan_up")
    dns_ok = overview.get("dns_ok")

    if not overview.get("scanning_enabled"):
        items.append(
            {
                "severity": "medium",
                "title": "Consent required",
                "detail": "Confirm network ownership before scanning.",
                "action": "consent",
            }
        )
    if exposures:
        items.append(
            {
                "severity": "high",
                "title": f"{exposures} high-risk open port{'s' if exposures != 1 else ''}",
                "detail": "Review exposures and harden or block.",
                "action": "exposures",
            }
        )
    if ids_n:
        items.append(
            {
                "severity": "high",
                "title": f"{ids_n} IDS finding{'s' if ids_n != 1 else ''}",
                "detail": "Port drift, ARP, DHCP, or DNS signals.",
                "action": "ids",
            }
        )
    if findings:
        items.append(
            {
                "severity": "medium",
                "title": f"{findings} open finding{'s' if findings != 1 else ''}",
                "detail": "Ack or investigate from the findings list.",
                "action": "findings",
            }
        )
    if unknown:
        items.append(
            {
                "severity": "medium",
                "title": f"{unknown} unknown device{'s' if unknown != 1 else ''}",
                "detail": "Trust, guest, or block from the device drawer.",
                "action": "unknown",
            }
        )
    if anomaly:
        items.append(
            {
                "severity": "medium",
                "title": f"{anomaly} device{'s' if anomaly != 1 else ''} with anomaly ≥40",
                "detail": "Review anomaly scores and baselines.",
                "action": "anomaly",
            }
        )
    if wan_up is False:
        items.append(
            {
                "severity": "high",
                "title": "WAN appears down",
                "detail": "Last WAN sample failed reachability.",
                "action": "health",
            }
        )
    elif dns_ok is False:
        items.append(
            {
                "severity": "medium",
                "title": "DNS check failed",
                "detail": "WAN sample reported DNS failure.",
                "action": "health",
            }
        )

    if not items:
        items.append(
            {
                "severity": "info",
                "title": "Nothing urgent",
                "detail": "No unknowns, open findings, or high-risk ports.",
                "action": "all",
            }
        )
    return items[:limit]
