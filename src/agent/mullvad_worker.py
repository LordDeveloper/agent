from __future__ import annotations

import asyncio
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

    try:
        count = await service.refresh_catalog()
        log.info("mullvad catalog relays=%s", count)
    except Exception:
        log.exception("mullvad catalog refresh failed")

    try:
        await asyncio.wait_for(stop_event.wait(), timeout=5)
        log.info("mullvad fallback worker stopped")
        return
    except asyncio.TimeoutError:
        pass

    while not stop_event.is_set():
        try:
            refreshed = False
            try:
                await service.refresh_catalog()
                refreshed = True
            except Exception:
                log.exception("mullvad catalog refresh failed")
            # These methods are async; await repair on the loop directly.
            # return value is an unawaited coroutine and .get() crashes.
            restored = await service.restore_interfaces()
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
                result = await service.fallback(refresh=not refreshed)
                changed = len(result.get("changed") or [])
                failed = len(result.get("failed") or [])
                if changed or failed:
                    log.info("mullvad fallback changed=%s failed=%s", changed, failed)
            else:
                log.debug("mullvad auto fallback disabled — restore only")

            # Soft-heal every cycle so a wiped policy-routing state recovers once
            # exit ifaces are up again. Force only when exits were touched.
            touched = bool(restored.get("restored") or changed)
            try:
                repair = await repair_peer_egress(
                    store,
                    data_dir=settings.data_dir,
                    force=touched,
                )
                if touched or (repair.get("rules") or 0) == 0:
                    log.info(
                        "peer egress heal forced=%s rules=%s ok=%s",
                        touched,
                        repair.get("rules"),
                        repair.get("ok"),
                    )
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
