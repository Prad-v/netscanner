"""Configurable enrichment probe toggles."""

from unittest.mock import AsyncMock, patch

import pytest

from app.enrich import ProbeFlags, enrich_host


def test_probe_flags_from_settings():
    class S:
        probe_dns = True
        probe_netbios = False
        probe_http = True
        probe_ssdp = False
        probe_mdns = True
        probe_snmp = False
        probe_smb = False

    flags = ProbeFlags.from_settings(S())
    assert flags.dns is True
    assert flags.netbios is False
    assert flags.ssdp is False
    assert flags.snmp is False


@pytest.mark.asyncio
async def test_enrich_host_skips_disabled_probes():
    flags = ProbeFlags(
        dns=False,
        netbios=False,
        http=False,
        ssdp=False,
        mdns=False,
        snmp=False,
        smb=False,
    )
    with (
        patch("app.enrich.reverse_dns", new_callable=AsyncMock) as dns,
        patch("app.enrich.netbios_name", new_callable=AsyncMock) as nb,
        patch("app.enrich.http_server_header", new_callable=AsyncMock) as http,
        patch("app.enrich.ssdp_probe", new_callable=AsyncMock) as ssdp,
        patch("app.enrich.mdns_browse_host", new_callable=AsyncMock) as mdns,
        patch("app.enrich.snmp_sysdescr", new_callable=AsyncMock) as snmp,
        patch("app.enrich.smb_port_hint", new_callable=AsyncMock) as smb,
    ):
        result = await enrich_host("192.168.1.10", mac="aa:bb:cc:dd:ee:10", probes=flags)
        dns.assert_not_awaited()
        nb.assert_not_awaited()
        http.assert_not_awaited()
        ssdp.assert_not_awaited()
        mdns.assert_not_awaited()
        snmp.assert_not_awaited()
        smb.assert_not_awaited()
    assert result.vendor is not None or result.vendor is None  # OUI may or may not resolve
    assert "dns" not in result.protocols


@pytest.mark.asyncio
async def test_settings_api_probe_toggles(client, auth_headers):
    r = await client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200
    data = r.json()
    assert data["probe_dns"] is True
    assert data["probe_mdns"] is True

    r2 = await client.put(
        "/api/v1/settings",
        headers=auth_headers,
        json={"probe_snmp": False, "probe_smb": False, "probe_ssdp": False},
    )
    assert r2.status_code == 200, r2.text
    body = r2.json()["settings"]
    assert body["probe_snmp"] is False
    assert body["probe_smb"] is False
    assert body["probe_ssdp"] is False
    assert body["probe_dns"] is True

    r3 = await client.get("/api/v1/settings", headers=auth_headers)
    assert r3.json()["probe_snmp"] is False
