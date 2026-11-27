from app.exposure_catalog import HOME_TCP_PORTS, profile_for


def test_catalog_has_home_relevant_ports():
    ports = {p.port for p in HOME_TCP_PORTS}
    assert 22 in ports
    assert 445 in ports
    assert 3389 in ports


def test_profile_for_unknown_port():
    p = profile_for(12345)
    assert p.service_name == "unknown"
    assert "Identify" in p.hardening_hint


def test_no_exploit_language_in_hints():
    banned = ("exploit", "payload", "shellcode", "bruteforce", "weapon")
    for profile in HOME_TCP_PORTS:
        text = profile.hardening_hint.lower()
        for word in banned:
            assert word not in text
