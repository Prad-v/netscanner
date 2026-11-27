import pytest

from app.firewall.mock import MockFirewallProvider


@pytest.mark.asyncio
async def test_mock_block_and_quarantine():
    fw = MockFirewallProvider()
    r = await fw.block_ip("10.255.0.50", "test")
    assert r.ok
    assert "10.255.0.50" in fw.blocked_ips
    q = await fw.quarantine_mac("aa:bb:cc:dd:ee:ff", "test")
    assert q.ok
    assert "aa:bb:cc:dd:ee:ff" in fw.quarantined_macs
