from __future__ import annotations

import logging
from uuid import uuid4

from app.firewall.base import FirewallProvider, FirewallResult

logger = logging.getLogger(__name__)


class MockFirewallProvider(FirewallProvider):
    """In-memory firewall for local/dev/testing."""

    name = "mock"

    def __init__(self) -> None:
        self.blocked_ips: set[str] = set()
        self.quarantined_macs: set[str] = set()
        self.paused_macs: set[str] = set()

    async def block_ip(self, ip: str, reason: str) -> FirewallResult:
        self.blocked_ips.add(ip)
        logger.info("mock firewall block_ip %s (%s)", ip, reason)
        return FirewallResult(ok=True, message=f"Blocked {ip}", external_id=str(uuid4()))

    async def unblock_ip(self, ip: str) -> FirewallResult:
        self.blocked_ips.discard(ip)
        return FirewallResult(ok=True, message=f"Unblocked {ip}", external_id=str(uuid4()))

    async def quarantine_mac(self, mac: str, reason: str) -> FirewallResult:
        self.quarantined_macs.add(mac.lower())
        logger.info("mock firewall quarantine_mac %s (%s)", mac, reason)
        return FirewallResult(ok=True, message=f"Quarantined {mac}", external_id=str(uuid4()))

    async def unquarantine_mac(self, mac: str) -> FirewallResult:
        self.quarantined_macs.discard(mac.lower())
        return FirewallResult(ok=True, message=f"Unquarantined {mac}", external_id=str(uuid4()))

    async def pause_mac(self, mac: str, reason: str) -> FirewallResult:
        self.paused_macs.add(mac.lower())
        logger.info("mock firewall pause_mac %s (%s)", mac, reason)
        return FirewallResult(ok=True, message=f"Paused internet for {mac}", external_id=str(uuid4()))

    async def unpause_mac(self, mac: str) -> FirewallResult:
        self.paused_macs.discard(mac.lower())
        return FirewallResult(ok=True, message=f"Unpaused internet for {mac}", external_id=str(uuid4()))
