from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class FirewallResult:
    ok: bool
    message: str
    external_id: str | None = None


class FirewallProvider(ABC):
    """Defensive firewall control — block/quarantine/pause on routers you own."""

    name: str = "base"

    @abstractmethod
    async def block_ip(self, ip: str, reason: str) -> FirewallResult:
        raise NotImplementedError

    @abstractmethod
    async def unblock_ip(self, ip: str) -> FirewallResult:
        raise NotImplementedError

    @abstractmethod
    async def quarantine_mac(self, mac: str, reason: str) -> FirewallResult:
        raise NotImplementedError

    async def unquarantine_mac(self, mac: str) -> FirewallResult:
        return FirewallResult(ok=False, message=f"unquarantine_mac not implemented for {self.name}")

    async def pause_mac(self, mac: str, reason: str) -> FirewallResult:
        """Pause / limit internet for a client MAC (router-dependent)."""
        return await self.quarantine_mac(mac, reason)

    async def unpause_mac(self, mac: str) -> FirewallResult:
        return await self.unquarantine_mac(mac)
