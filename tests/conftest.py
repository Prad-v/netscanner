import os
import uuid
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

os.environ.setdefault("NETSCANNER_API_TOKEN", "test-token")
os.environ.setdefault("NETSCANNER_OWN_NETWORK_CONFIRMED", "true")
os.environ.setdefault("NETSCANNER_FIREWALL_PROVIDER", "mock")
os.environ.setdefault("NETSCANNER_SUBNET", "10.255.0.0/24")
os.environ.setdefault("NETSCANNER_DISCOVERY_INTERVAL_SEC", "3600")
os.environ.setdefault("NETSCANNER_EXPOSURE_INTERVAL_SEC", "3600")
os.environ.setdefault("NETSCANNER_MONITOR_INTERVAL_SEC", "3600")
os.environ.setdefault("NETSCANNER_FORCE_DEMO", "true")
os.environ.setdefault("NETSCANNER_SKIP_SWEEP", "true")

# Placeholder until each client fixture sets a unique dir.
os.environ.setdefault("NETSCANNER_DATA_DIR", f"/tmp/netscanner-pytest-{uuid.uuid4().hex}")

from app import db as dbmod
from app.config import get_settings
from app.db import init_db, init_engine
from app.firewall.factory import get_firewall_provider
from app.main import app
from app.runtime_settings import clear_runtime_cache


@pytest.fixture(autouse=True)
def _clear_caches():
    get_settings.cache_clear()
    get_firewall_provider.cache_clear()
    clear_runtime_cache()
    yield
    get_settings.cache_clear()
    get_firewall_provider.cache_clear()
    clear_runtime_cache()


@pytest_asyncio.fixture
async def client():
    # Isolate SQLite per test so settings/discovery mutations cannot leak.
    data = Path(f"/tmp/netscanner-pytest-{uuid.uuid4().hex}")
    data.mkdir(parents=True, exist_ok=True)
    os.environ["NETSCANNER_DATA_DIR"] = str(data)
    os.environ["NETSCANNER_SUBNET"] = "10.255.0.0/24"
    os.environ["NETSCANNER_FORCE_DEMO"] = "true"
    os.environ["NETSCANNER_OWN_NETWORK_CONFIRMED"] = "true"
    get_settings.cache_clear()
    clear_runtime_cache()
    get_firewall_provider.cache_clear()

    if dbmod._engine is not None:
        await dbmod._engine.dispose()
    dbmod._engine = None
    dbmod._session_factory = None

    init_engine()
    await init_db()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
def auth_headers():
    return {"X-API-Token": "test-token"}
