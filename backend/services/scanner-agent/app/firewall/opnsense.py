"""OPNsense alias/API integration — block via alias_util + apply.

Requires NETSCANNER_FIREWALL_URL + NETSCANNER_FIREWALL_API_KEY
(`key:secret` Basic auth recommended).
"""

from __future__ import annotations

import logging

import httpx

from app.firewall.base import FirewallProvider, FirewallResult

logger = logging.getLogger(__name__)

ALIAS_NAME = "netscanner_block"


class OPNsenseFirewallProvider(FirewallProvider):
    name = "opnsense"

    def __init__(self, base_url: str, api_key: str, verify_tls: bool = True) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.verify_tls = verify_tls

    def _auth(self):
        if ":" in self.api_key and not self.api_key.lower().startswith("bearer "):
            key, secret = self.api_key.split(":", 1)
            return {}, (key, secret)
        token = self.api_key.removeprefix("Bearer ").strip()
        return {"Authorization": f"Bearer {token}"}, None

    async def _request(self, method: str, path: str, json_body: dict | None = None) -> httpx.Response:
        headers, auth = self._auth()
        headers = {**headers, "Content-Type": "application/json"}
        async with httpx.AsyncClient(verify=self.verify_tls, timeout=10.0, auth=auth) as client:
            return await client.request(method, f"{self.base_url}{path}", headers=headers, json=json_body)

    async def _apply(self) -> None:
        try:
            await self._request("POST", "/api/firewall/alias/reconfigure", {})
        except Exception:
            logger.debug("OPNsense alias reconfigure failed", exc_info=True)

    async def block_ip(self, ip: str, reason: str) -> FirewallResult:
        if not self.base_url or not self.api_key:
            return FirewallResult(ok=False, message="OPNsense URL/API key not configured")
        payload = {"address": ip, "description": reason}
        try:
            resp = await self._request("POST", f"/api/firewall/alias_util/add/{ALIAS_NAME}", payload)
            if resp.status_code >= 400:
                return FirewallResult(ok=False, message=f"OPNsense error: {resp.status_code} {resp.text[:200]}")
            await self._apply()
            return FirewallResult(ok=True, message=f"Requested block for {ip}", external_id=ip)
        except Exception as exc:
            logger.exception("opnsense block failed")
            return FirewallResult(ok=False, message=str(exc))

    async def unblock_ip(self, ip: str) -> FirewallResult:
        if not self.base_url or not self.api_key:
            return FirewallResult(ok=False, message="OPNsense URL/API key not configured")
        try:
            resp = await self._request(
                "POST",
                f"/api/firewall/alias_util/delete/{ALIAS_NAME}",
                {"address": ip},
            )
            if resp.status_code >= 400:
                return FirewallResult(ok=False, message=f"OPNsense error: {resp.status_code}")
            await self._apply()
            return FirewallResult(ok=True, message=f"Requested unblock for {ip}", external_id=ip)
        except Exception as exc:
            return FirewallResult(ok=False, message=str(exc))

    async def quarantine_mac(self, mac: str, reason: str) -> FirewallResult:
        return FirewallResult(
            ok=False,
            message=(
                f"MAC quarantine for {mac} needs a Wi‑Fi controller; "
                f"block the device IP via alias `{ALIAS_NAME}` instead. Reason: {reason}"
            ),
        )

    async def unquarantine_mac(self, mac: str) -> FirewallResult:
        return FirewallResult(
            ok=False,
            message=f"MAC unquarantine not available on OPNsense alone for {mac}; unblock the device IP.",
        )

    async def pause_mac(self, mac: str, reason: str) -> FirewallResult:
        return await self.quarantine_mac(mac, reason)

    async def unpause_mac(self, mac: str) -> FirewallResult:
        return await self.unquarantine_mac(mac)
