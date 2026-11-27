import pytest

from app.tools import ping_host, wake_on_lan


@pytest.mark.asyncio
async def test_ping_refuses_public_ip():
    result = await ping_host("8.8.8.8")
    assert result.ok is False
    assert "Refusing" in result.summary


@pytest.mark.asyncio
async def test_wol_rejects_bad_mac():
    result = await wake_on_lan(" ag")
    assert result.ok is False


@pytest.mark.asyncio
async def test_export_json_and_csv(client, auth_headers):
    await client.post("/api/v1/scans/discovery", headers=auth_headers, json={})
    js = await client.get("/api/v1/export/devices?format=json", headers=auth_headers)
    assert js.status_code == 200
    assert js.headers["content-type"].startswith("application/json")
    assert isinstance(js.json(), list)

    csv_res = await client.get("/api/v1/export/devices?format=csv", headers=auth_headers)
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.headers["content-type"]
    header = csv_res.text.splitlines()[0]
    assert "ip" in header and "mac" in header and "hostname" in header


@pytest.mark.asyncio
async def test_classify_mdns_chromecast():
    from app.enrich import classify_device

    dtype, os_guess, model = classify_device(
        ip="192.168.1.50",
        mac="aa:bb:cc:dd:ee:50",
        hostname=None,
        vendor="Google",
        brand="Google",
        notes={"mdns_services": ["_googlecast._tcp"], "model_hint": "Chromecast"},
        local_ip="192.168.1.10",
    )
    assert dtype == "media"
    assert model and "Chromecast" in model
