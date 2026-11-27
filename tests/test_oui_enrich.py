from app.enrich import classify_device
from app.oui import brand_from_vendor, vendor_from_mac


def test_oui_known_prefix():
    pi = vendor_from_mac("b8:27:eb:00:11:22")
    assert pi is not None and "Raspberry" in pi
    netgear = vendor_from_mac("b0:39:56:d4:55:19")
    assert netgear is not None and ("Netgear" in netgear or "NETGEAR" in netgear)


def test_oui_skips_randomized_mac():
    # Locally administered bit set — unreliable for manufacturer
    assert vendor_from_mac("c2:3d:72:cc:cb:74") is None


def test_brand_from_vendor():
    assert brand_from_vendor("TP-Link Technologies Co., Ltd.") == "TP-Link"


def test_classify_router_and_laptop():
    dtype, os_guess, _model = classify_device(
        ip="192.168.1.254",
        mac="a8:40:f8:00:00:01",
        hostname=None,
        vendor="TP-Link",
        brand="TP-Link",
        notes={},
        local_ip="192.168.1.221",
    )
    assert dtype == "router"

    dtype2, os2, _ = classify_device(
        ip="192.168.1.221",
        mac="c2:3d:72:cc:cb:74",
        hostname="this-laptop",
        vendor=None,
        brand=None,
        notes={},
        local_ip="192.168.1.221",
    )
    assert dtype2 == "laptop"
