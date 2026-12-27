from __future__ import annotations

import asyncio
import time
from typing import TYPE_CHECKING

from agent.logutil import get_logger
from agent.support.interface_lifecycle import lifecycle_limits
from agent.support.mullvad import MullvadService
from agent.support.peer_egress import repair_peer_egress

if TYPE_CHECKING:
    from agent.config import AgentSettings
    from agent.db import Store

log = get_logger("mullvad.worker")


async def mullvad_worker_loop(
    store: Store,
    settings: AgentSettings,
    stop_event: asyncio.Event,
) -> None:
    # Default 90s: the previous 30s cycle thrashed exits (probe flake → relay switch → no data).
    interval = max(60.0, float(getattr(settings, "mullvad_fallback_interval", 90.0) or 0))
    log.info("mullvad fallback worker started interval=%ss", interval)
    limit, timeout = lifecycle_limits(settings)
    service = MullvadService(
        store, config_dir=settings.wireguard_config_dir,
        lifecycle_concurrency=limit, lifecycle_timeout=timeout,
    )

    maintenance_interval = 300.0
    next_discovery = 0.0
    next_heal = 0.0

    while not stop_event.is_set():
        try:
            if time.monotonic() >= next_discovery:
                try:
                    await service.refresh_catalog()
                    next_discovery = time.monotonic() + maintenance_interval
                except Exception:
                    log.exception("mullvad catalog refresh failed")

            restored = await service.restore_interfaces(check_interval=maintenance_interval)
            if restored.get("restored") or restored.get("failed"):
                log.info(
                    "mullvad restore restored=%s failed=%s",
                    restored.get("restored"),
                    restored.get("failed"),
                )

            changed = 0
            auto_fallback = False
            try:
                auto_fallback = bool(await service.auto_fallback_enabled())
            except Exception:
                log.exception("mullvad auto_fallback flag read failed; skipping automatic switches")

            if auto_fallback:
                result = await service.fallback(refresh=False, automatic=True)
                changed = len(result.get("changed") or [])
                failed = len(result.get("failed") or [])
                if changed or failed:
                    log.info("mullvad fallback changed=%s failed=%s", changed, failed)
            else:
                log.debug("mullvad auto fallback disabled — restore only")

            # Keep periodic recovery for external rule changes; topology changes heal immediately.
            touched = bool(restored.get("restored") or changed)
            if touched or time.monotonic() >= next_heal:
                try:
                    repair = await repair_peer_egress(store, data_dir=settings.data_dir, force=touched)
                    if repair.get("ok"):
                        next_heal = time.monotonic() + maintenance_interval
                    if touched:
                        log.info("peer egress healed rules=%s ok=%s", repair.get("rules"), repair.get("ok"))
                except Exception:
                    log.exception("peer egress heal after mullvad cycle failed")
        except Exception:
            log.exception("mullvad fallback cycle failed")

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
            break
        except asyncio.TimeoutError:
            continue

    log.info("mullvad fallback worker stopped")
