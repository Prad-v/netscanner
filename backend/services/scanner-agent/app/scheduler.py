"""Background monitor loops for discovery / exposure / retention / WAN / reports."""

from __future__ import annotations

import asyncio
import logging

from app import services
from app.config import Settings
from app.db import session_factory
from app.notify import notify_event
from app.report import build_health_report
from app.runtime_settings import current_settings, load_runtime_settings
from app.wan_health import sample_wan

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
            asyncio.create_task(self._loop("wan", "monitor_interval_sec", self._wan)),
            asyncio.create_task(self._loop("report", "report_interval_sec", self._report)),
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
        await asyncio.sleep(2 if name != "report" else 15)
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
            try:
                from app.wireless import (
                    alert_unexpected_ssids,
                    alert_unknown_wireless_clients,
                    resolve_wifi_status,
                    sample_wireless_from_devices,
                    sync_access_points,
                )

                await sample_wireless_from_devices(session, settings)
                await sync_access_points(session, settings)
                await alert_unknown_wireless_clients(session, settings)
                wifi = await resolve_wifi_status(settings)
                await alert_unexpected_ssids(session, settings, wifi=wifi)
            except Exception:
                logger.exception("wireless monitor pass failed")

    async def _wan(self) -> None:
        settings = await self._effective()
        async with session_factory()() as session:
            await sample_wan(session, settings)

    async def _report(self) -> None:
        settings = await self._effective()
        async with session_factory()() as session:
            report = await build_health_report(session, settings)
            await notify_event(
                settings,
                event_type="health_report",
                message=report["summary"],
                severity="info",
                device={"markdown": report["markdown"], "json": report["json_payload"]},
                force=True,
            )
