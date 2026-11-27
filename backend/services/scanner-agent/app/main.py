import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.api import router as api_router
from app.auth_routes import router as auth_router
from app.config import get_settings
from app.db import init_db, init_engine, session_factory
from app.runtime_settings import load_runtime_settings
from app.scheduler import MonitorScheduler

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("netscanner")

STATIC_DIR = Path(__file__).parent / "static"
scheduler: MonitorScheduler | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global scheduler
    bootstrap = get_settings()
    logging.getLogger().setLevel(bootstrap.log_level.upper())
    init_engine()
    await init_db()
    async with session_factory()() as session:
        settings = await load_runtime_settings(session)
    logging.getLogger().setLevel(settings.log_level.upper())
    scheduler = MonitorScheduler(settings)
    await scheduler.start()
    logger.info("NetScanner agent v%s ready (firewall=%s)", __version__, settings.firewall_provider)
    yield
    if scheduler:
        await scheduler.stop()


app = FastAPI(
    title="NetScanner",
    description=(
        "Defensive home-network visibility agent: discover devices, inventory exposed "
        "services, track changes, and propose firewall blocks on networks you own."
    ),
    version=__version__,
    lifespan=lifespan,
)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "scanner-agent", "version": __version__}


app.include_router(auth_router)
app.include_router(api_router)

if STATIC_DIR.exists():
    app.mount("/assets", StaticFiles(directory=STATIC_DIR), name="assets")


@app.get("/")
async def dashboard() -> FileResponse:
    index = STATIC_DIR / "index.html"
    return FileResponse(
        index,
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )
