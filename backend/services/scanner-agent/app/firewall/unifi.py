"""UniFi Network application integration (client block / unblock / pause)."""

from __future__ import annotations

import logging

import httpx

from app.firewall.base import FirewallProvider, FirewallResult

logger = logging.getLogger(__name__)


class UniFiFirewallProvider(FirewallProvider):
    name = "unifi"

    def __init__(self, base_url: str, api_key: str, verify_tls: bool = True) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.verify_tls = verify_tls

    def _headers(self) -> dict[str, str]:
        return {"X-API-KEY": self.api_key, "Content-Type": "application/json"}

    async def _stamgr(self, cmd: str, mac: str) -> FirewallResult:
        if not self.base_url or not self.api_key:
            return FirewallResult(ok=False, message="UniFi URL/API key not configured")
        mac_n = mac.lower()
        paths = [
            "/proxy/network/api/s/default/cmd/stamgr",
            "/api/s/default/cmd/stamgr",
        ]
        last_err = "no UniFi endpoint reached"
        try:
            async with httpx.AsyncClient(verify=self.verify_tls, timeout=10.0) as client:
                for path in paths:
                    resp = await client.post(
                        f"{self.base_url}{path}",
                        headers=self._headers(),
                        json={"cmd": cmd, "mac": mac_n},
                    )
                    if resp.status_code < 400:
                        return FirewallResult(
                            ok=True,
                            message=f"UniFi {cmd} requested for {mac_n}",
                            external_id=mac_n,
                        )
                    last_err = f"{resp.status_code} {resp.text[:200]}"
        except Exception as exc:
            logger.exception("unifi stamgr failed")
            return FirewallResult(ok=False, message=str(exc))
        return FirewallResult(ok=False, message=f"UniFi error: {last_err}")

    async def block_ip(self, ip: str, reason: str) -> FirewallResult:
        return FirewallResult(
            ok=False,
            message=f"Prefer quarantine_mac / pause_mac for UniFi. IP {ip} not blocked ({reason}).",
        )

    async def unblock_ip(self, ip: str) -> FirewallResult:
        return FirewallResult(ok=False, message=f"UniFi IP unblock not implemented for {ip}")

    async def quarantine_mac(self, mac: str, reason: str) -> FirewallResult:
        result = await self._stamgr("block-sta", mac)
        if result.ok:
            result.message = f"{result.message} ({reason})"
        return result

    async def unquarantine_mac(self, mac: str) -> FirewallResult:
        return await self._stamgr("unblock-sta", mac)

    async def pause_mac(self, mac: str, reason: str) -> FirewallResult:
        # UniFi "block-sta" effectively pauses LAN/WAN for the client.
        result = await self._stamgr("block-sta", mac)
        if result.ok:
            result.message = f"Paused (blocked) UniFi client {mac.lower()} ({reason})"
        return result

    async def unpause_mac(self, mac: str) -> FirewallResult:
        return await self._stamgr("unblock-sta", mac)
