from app.discovery import normalize_mac, synthetic_demo_hosts, vendor_from_mac


def test_normalize_mac():
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"


def test_vendor_hint():
    vendor = vendor_from_mac("b8:27:eb:00:11:22")
    assert vendor is not None
    assert "Raspberry" in vendor


def test_synthetic_demo_hosts_in_scope():
    hosts = synthetic_demo_hosts("10.255.0.0/24")
    assert len(hosts) >= 3
    assert all(h.ip.startswith("10.255.0.") for h in hosts)
