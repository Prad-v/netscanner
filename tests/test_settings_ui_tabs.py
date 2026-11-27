"""Settings page multi-tab UI structure checks."""

from pathlib import Path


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

EXPECTED_TABS = (
    "network",
    "cadence",
    "firewall",
    "retention",
    "probes",
    "alerts",
    "demo",
    "users",
)


def test_settings_page_has_section_tabs():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    css = (STATIC / "styles.css").read_text(encoding="utf-8")
    js = (STATIC / "app.js").read_text(encoding="utf-8")

    assert 'class="settings-tabs"' in html
    assert 'id="settingsForm"' in html
    assert 'id="settingsUsersPane"' in html
    assert "function setSettingsTab" in js
    assert ".settings-tabs" in css
    assert ".settings-tab.active" in css

    for tab in EXPECTED_TABS:
        assert f'data-settings-tab="{tab}"' in html, f"missing settings tab button: {tab}"
        assert f'data-settings-pane="{tab}"' in html, f"missing settings pane: {tab}"
