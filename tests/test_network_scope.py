import pytest

from app.network_scope import detect_default_subnet, hosts_in_subnet, is_private_ip, parse_subnet


def test_private_ip_detection():
    assert is_private_ip("192.168.1.10")
    assert is_private_ip("10.0.0.5")
    assert not is_private_ip("8.8.8.8")
    assert not is_private_ip("127.0.0.1")


def test_parse_subnet_rejects_public():
    with pytest.raises(ValueError):
        parse_subnet("8.8.8.0/24")


def test_hosts_in_subnet_limited():
    hosts = hosts_in_subnet("10.255.0.0/24", limit=10)
    assert len(hosts) == 10
    assert hosts[0].startswith("10.255.0.")


def test_detect_default_subnet_returns_private_or_none():
    subnet = detect_default_subnet()
    if subnet is not None:
        parse_subnet(subnet)
