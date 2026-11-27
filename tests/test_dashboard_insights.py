"""Tests for home dashboard network pulse / quick insights."""

from pathlib import Path

import pytest

from app.insights import attention_items, network_pulse

def _static_dir() -> Path:
    here = Path(__file__).resolve()
    candidates = [
        here.parents[1] / "backend/services/scanner-agent/app/static",
        Path("/app/app/static"),
        here.parents[1] / "app/static",
    ]
    for path in candidates:
        if (path / "index.html").is_file():
            return path
    raise FileNotFoundError("scanner-agent static assets not found")


STATIC = _static_dir()


def _base_overview(**overrides):
    data = {
        "device_count": 10,
        "online_count": 8,
        "unknown_count": 0,
        "open_findings": 0,
        "high_risk_exposures": 0,
        "high_anomaly_count": 0,
        "ids_open_findings": 0,
        "scanning_enabled": True,
        "wan_up": True,
        "dns_ok": True,
    }
    data.update(overrides)
    return data


def test_pulse_healthy_when_clean():
    pulse = network_pulse(_base_overview())
    assert pulse["level"] == "healthy"
    assert pulse["label"] == "Healthy"
    assert pulse["attention_count"] == 0
    assert "online" in pulse["summary"].lower()


def test_pulse_attention_for_unknowns():
    pulse = network_pulse(_base_overview(unknown_count=2, open_findings=1))
    assert pulse["level"] == "attention"
    assert pulse["attention_count"] >= 2
    assert "unknown" in pulse["summary"].lower()


def test_pulse_risk_for_high_exposures_and_ids():
    pulse = network_pulse(_base_overview(high_risk_exposures=1, ids_open_findings=2))
    assert pulse["level"] == "risk"
    assert "Elevated" in pulse["label"] or "risk" in pulse["label"].lower() or "attention" in pulse["label"].lower()


def test_pulse_consent_needed():
    pulse = network_pulse(_base_overview(scanning_enabled=False))
    assert pulse["level"] == "attention"
    assert "Consent" in pulse["label"]


def test_pulse_wan_down_is_risk():
    pulse = network_pulse(_base_overview(wan_up=False))
    assert pulse["level"] == "risk"


def test_attention_items_empty_network_is_calm():
    items = attention_items(_base_overview())
    assert len(items) == 1
    assert items[0]["action"] == "all"
    assert items[0]["severity"] == "info"


def test_attention_items_prioritize_exposures():
    items = attention_items(
        _base_overview(high_risk_exposures=3, unknown_count=1, open_findings=2)
    )
    actions = [i["action"] for i in items]
    assert actions[0] == "exposures"
    assert "unknown" in actions
    assert "findings" in actions


def test_dashboard_static_has_insight_home():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    css = (STATIC / "styles.css").read_text(encoding="utf-8")
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    for needle in (
        'id="insightsHome"',
        'id="pulseStrip"',
        'id="insightAttention"',
        'id="insightActivity"',
        'id="insightSnapshot"',
        "renderPulse",
        "refreshInsightActivity",
    ):
        assert needle in html or needle in js, f"missing {needle}"
    assert ".pulse-strip" in css
    assert ".insights-columns" in css


@pytest.mark.asyncio
async def test_overview_includes_pulse_fields(client, auth_headers):
    res = await client.get("/api/v1/overview", headers=auth_headers)
    assert res.status_code == 200
    body = res.json()
    for key in (
        "pulse_level",
        "pulse_label",
        "pulse_summary",
        "attention_count",
        "attention_items",
    ):
        assert key in body
    assert body["pulse_level"] in {"healthy", "attention", "risk"}
    assert isinstance(body["attention_items"], list)
    assert body["attention_items"], "expected at least one attention row"
    row = body["attention_items"][0]
    assert {"severity", "title", "detail", "action"} <= set(row)
