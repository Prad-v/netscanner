import pytest


@pytest.mark.asyncio
async def test_ingest_hosts_replaces_demo_scope(client, auth_headers):
    # Seed demo-style discovery first
    await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})
    before = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    assert len(before) >= 1

    payload = {
        "subnet": "192.168.50.0/24",
        "replace": True,
        "hosts": [
            {
                "ip": "192.168.50.1",
                "mac": "aa:bb:cc:dd:ee:01",
                "hostname": "gateway.lan",
                "source": "arp",
            },
            {
                "ip": "192.168.50.20",
                "mac": "aa:bb:cc:dd:ee:20",
                "hostname": "phone.lan",
                "source": "arp",
            },
        ],
    }
    res = await client.post("/api/v1/ingest/hosts", headers=auth_headers, json=payload)
    assert res.status_code == 200
    body = res.json()
    assert body["upserted"] == 2

    devices = (await client.get("/api/v1/devices", headers=auth_headers)).json()
    ips = {d["ip"] for d in devices}
    assert ips == {"192.168.50.1", "192.168.50.20"}
    overview = (await client.get("/api/v1/overview", headers=auth_headers)).json()
    assert overview["subnet"] == "192.168.50.0/24"
    assert overview["scan_mode"] in {"live", "demo"}
