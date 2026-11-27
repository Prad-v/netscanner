"""Curated home-LAN exposure catalog.

Defensive inventory only: maps common ports to severity and hardening hints.
No exploit guidance.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PortProfile:
    port: int
    service_name: str
    severity: str  # info|low|medium|high|critical
    hardening_hint: str
    expected_on_home_lan: bool = False


# Home-relevant TCP ports for exposure inventory (connect probe only).
HOME_TCP_PORTS: tuple[PortProfile, ...] = (
    PortProfile(22, "ssh", "medium", "Restrict SSH to trusted hosts or disable password auth; prefer key-only."),
    PortProfile(23, "telnet", "critical", "Disable Telnet; use SSH instead."),
    PortProfile(53, "dns", "medium", "Only run DNS on intended resolvers; block WAN exposure."),
    PortProfile(80, "http", "low", "Prefer HTTPS; keep admin UIs off the guest VLAN."),
    PortProfile(135, "msrpc", "high", "Block Windows RPC from untrusted LAN segments."),
    PortProfile(139, "netbios-ssn", "high", "Disable SMB1/NetBIOS if unused; isolate file shares."),
    PortProfile(443, "https", "info", "Ensure certificates are valid; limit admin panels to trusted VLAN."),
    PortProfile(445, "smb", "high", "Do not expose SMB beyond trusted devices; keep patched."),
    PortProfile(548, "afp", "medium", "Prefer SMB/AFP off unless needed; restrict to trusted hosts."),
    PortProfile(631, "ipp", "low", "Printer services: keep firmware updated; isolate printers."),
    PortProfile(1883, "mqtt", "medium", "Require auth on MQTT; do not expose to guest Wi-Fi."),
    PortProfile(3306, "mysql", "high", "Databases should not be reachable from IoT/guest networks."),
    PortProfile(3389, "rdp", "critical", "Disable RDP on LAN if unused; require strong auth and network isolation."),
    PortProfile(5432, "postgres", "high", "Bind DB to localhost or trusted VLAN only."),
    PortProfile(5900, "vnc", "high", "Avoid unauthenticated VNC; tunnel or disable."),
    PortProfile(6379, "redis", "critical", "Never expose Redis without auth; bind to localhost."),
    PortProfile(8080, "http-alt", "medium", "Common IoT admin port — change defaults and isolate."),
    PortProfile(8443, "https-alt", "medium", "Admin HTTPS alternate — restrict source networks."),
    PortProfile(9100, "jetdirect", "low", "Printer raw port — put printers on IoT VLAN."),
    PortProfile(27017, "mongodb", "critical", "Do not expose MongoDB on the LAN without auth and ACLs."),
)

PORT_BY_NUMBER: dict[int, PortProfile] = {p.port: p for p in HOME_TCP_PORTS}


def profile_for(port: int) -> PortProfile:
    return PORT_BY_NUMBER.get(
        port,
        PortProfile(
            port=port,
            service_name="unknown",
            severity="low",
            hardening_hint="Identify the service and close it if not required.",
        ),
    )
