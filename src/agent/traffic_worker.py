from __future__ import annotations

import asyncio
import time
from typing import TYPE_CHECKING

from agent.logutil import get_logger
from agent.traffic.service import TrafficService

if TYPE_CHECKING:
    from agent.config import AgentSettings
    from agent.registry import CoreRegistry

log = get_logger("traffic.worker")


def sample_rest_seconds(interval: float, elapsed: float) -> float:
    """Keep cadence when cheap; reserve equal rest after an overloaded cycle."""
    return max(1.0, elapsed, interval - elapsed)


async def traffic_worker_loop(
    registry: CoreRegistry,
    traffic: TrafficService,
    settings: AgentSettings,
    stop_event: asyncio.Event,
) -> None:
    """Sample serially with backpressure, without an extra idle Xray stats dump."""
    interval = max(1.0, float(settings.traffic_sample_interval))
    log.info("traffic worker started interval=%ss", interval)
    try:
        while not stop_event.is_set():
            started = time.monotonic()
            try:
                stats = await traffic.sample_cores_blocking(registry)
                if stats.get("pending", 0) or stats.get("regressed", 0):
                    report = log.info if stats.get("regressed", 0) else log.debug
                    report(
                        "traffic sample clients=%s pending=%s initialized=%s regressed=%s",
                        stats.get("clients_seen", 0),
                        stats.get("pending", 0),
                        stats.get("initialized", 0),
                        stats.get("regressed", 0),
                    )
            except Exception:
                log.exception("traffic sample cycle failed")

            elapsed = max(0.0, time.monotonic() - started)
            delay = sample_rest_seconds(interval, elapsed)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=delay)
                break
            except asyncio.TimeoutError:
                continue
    finally:
        traffic.cancel_inflight_sample()
        log.info("traffic worker stopped")
