"""Background monitor loops for discovery / exposure / retention."""

from __future__ import annotations

import asyncio
import logging

from app.config import Settings
from app.db import session_factory
from app import services
from app.runtime_settings import current_settings, load_runtime_settings

logger = logging.getLogger(__name__)


class MonitorScheduler:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()

    async def start(self) -> None:
        self._stop.clear()
        self._tasks = [
            asyncio.create_task(self._loop("discovery", "discovery_interval_sec", self._discovery)),
            asyncio.create_task(self._loop("exposure", "exposure_interval_sec", self._exposure)),
            asyncio.create_task(self._loop("monitor", "monitor_interval_sec", self._monitor)),
        ]
        logger.info("Monitor scheduler started")

    async def stop(self) -> None:
        self._stop.set()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        logger.info("Monitor scheduler stopped")

    def _interval(self, attr: str) -> int:
        settings = current_settings()
        return int(getattr(settings, attr, 300))

    async def _loop(self, name: str, interval_attr: str, coro_factory) -> None:
        # Stagger startup slightly
        await asyncio.sleep(2)
        while not self._stop.is_set():
            try:
                await coro_factory()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("scheduler %s failed", name)
            interval = max(30, self._interval(interval_attr))
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=interval)
            except asyncio.TimeoutError:
                continue

    async def _effective(self) -> Settings:
        async with session_factory()() as session:
            return await load_runtime_settings(session)

    async def _discovery(self) -> None:
        settings = await self._effective()
        async with session_factory()() as session:
            try:
                await services.upsert_discovery(session, settings)
            except PermissionError:
                logger.debug("discovery skipped — consent not granted")

    async def _exposure(self) -> None:
        settings = await self._effective()
        async with session_factory()() as session:
            try:
                await services.run_exposure_scan(session, settings)
            except PermissionError:
                logger.debug("exposure skipped — consent not granted")

    async def _monitor(self) -> None:
        settings = await self._effective()
        async with session_factory()() as session:
            await services.run_monitor_pass(session, settings)
