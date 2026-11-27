"""Multi-subnet scope parsing and settings."""

import pytest

from app.network_scope import (
    assert_targets_in_scope,
    ip_in_subnets,
    normalize_subnets,
    parse_subnet,
    parse_subnets,
    subnet_list,
)


def test_parse_multiple_subnets_comma_and_space():
    nets = parse_subnets("192.168.1.0/24, 192.168.86.0/24")
    assert [str(n) for n in nets] == ["192.168.1.0/24", "192.168.86.0/24"]
    nets2 = parse_subnets("10.0.0.0/24\n10.0.1.0/24;10.0.0.0/24")
    assert [str(n) for n in nets2] == ["10.0.0.0/24", "10.0.1.0/24"]


def test_normalize_subnets_dedupes():
    assert normalize_subnets("192.168.1.0/24,192.168.1.0/24") == "192.168.1.0/24"


def test_parse_subnet_rejects_list_string():
    with pytest.raises(ValueError):
        parse_subnet("192.168.1.0/24, 10.0.0.0/24")


def test_ip_in_subnets():
    scope = "192.168.1.0/24, 10.0.0.0/24"
    assert ip_in_subnets("192.168.1.50", scope)
    assert ip_in_subnets("10.0.0.9", scope)
    assert not ip_in_subnets("192.168.86.29", scope)


def test_assert_targets_multi_scope():
    assert_targets_in_scope(["192.168.1.10", "10.0.0.5"], "192.168.1.0/24,10.0.0.0/24")
    with pytest.raises(ValueError):
        assert_targets_in_scope(["8.8.8.8"], "192.168.1.0/24")


@pytest.mark.asyncio
async def test_settings_accepts_multiple_subnets(client, auth_headers):
    r = await client.put(
        "/api/v1/settings",
        headers=auth_headers,
        json={"subnet": "10.255.0.0/24, 10.255.1.0/24", "force_demo": True},
    )
    assert r.status_code == 200, r.text
    body = r.json()["settings"]
    assert body["subnet"] == "10.255.0.0/24, 10.255.1.0/24"
    assert body["subnets"] == ["10.255.0.0/24", "10.255.1.0/24"]

    overview = await client.get("/api/v1/overview", headers=auth_headers)
    assert overview.status_code == 200
    data = overview.json()
    assert "10.255.0.0/24" in (data.get("subnet") or "")
    assert set(data.get("subnets") or []) == {"10.255.0.0/24", "10.255.1.0/24"}


@pytest.mark.asyncio
async def test_discovery_across_multiple_demo_subnets(client, auth_headers):
    await client.put(
        "/api/v1/settings",
        headers=auth_headers,
        json={
            "subnet": "10.255.0.0/24, 10.255.1.0/24",
            "force_demo": True,
            "own_network_confirmed": True,
        },
    )
    r = await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})
    assert r.status_code == 200, r.text
    devices = await client.get("/api/v1/devices", headers=auth_headers)
    assert devices.status_code == 200
    ips = {d["ip"] for d in devices.json()}
    # Demo hosts are generated per subnet; expect presence from both /24s.
    assert any(ip.startswith("10.255.0.") for ip in ips)
    assert any(ip.startswith("10.255.1.") for ip in ips)


def test_subnet_list_helper():
    assert subnet_list(["192.168.0.0/24", "192.168.0.0/24"]) == ["192.168.0.0/24"]
