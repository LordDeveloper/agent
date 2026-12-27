"""Bring enabled VPN cores online when the agent process starts."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from agent.asyncutil import gather_independent, maybe_await, run_sync

if TYPE_CHECKING:
    from agent.config import AgentSettings
    from agent.registry import CoreRegistry


async def bootstrap_enabled_cores(
    settings: AgentSettings,
    registry: CoreRegistry,
    log: logging.Logger | None = None,
) -> None:
    """Start xray and bring up wireguard/amnezia interfaces for enabled cores."""
    logger = log or logging.getLogger("app")
    await _refresh_boot_egress(settings, registry, logger)
    enabled = set(settings.cores())

    for key in ("xray", "wireguard", "amnezia", "l2tp", "openvpn"):
        if key not in enabled:
            continue
        driver = registry._drivers.get(key)
        if driver is None:
            continue
        try:
            if not driver.installed():
                logger.info("supervisor skip core=%s: not installed", key)
                continue
            if key == "xray":
                if await maybe_await(driver.running()):
                    logger.info("supervisor core=%s already running", key)
                    try:
                        await maybe_await(driver.sync_proxy_protocol_forwarders())
                    except Exception as exc:
                        logger.warning("supervisor pp-forward sync failed core=%s: %s", key, exc)
                    try:
                        await maybe_await(driver.reconcile_persisted_clients())
                    except Exception as exc:
                        logger.warning("supervisor xray client reconcile failed: %s", exc)
                    continue
                logger.info("supervisor starting core=%s", key)
                await maybe_await(driver.enable())
                try:
                    await maybe_await(driver.sync_proxy_protocol_forwarders())
                except Exception as exc:
                    logger.warning("supervisor pp-forward sync failed core=%s: %s", key, exc)
            elif key == "l2tp":
                if await maybe_await(driver.running()):
                    logger.info("supervisor core=%s already running; reconcile companions", key)
                    try:
                        await maybe_await(driver.reconcile_runtime())
                    except Exception as exc:
                        logger.warning("supervisor l2tp companion reconcile failed: %s", exc)
                    continue
                logger.info("supervisor starting core=%s", key)
                await maybe_await(driver.enable())
            elif key == "openvpn":
                if await maybe_await(driver.running()):
                    logger.info("supervisor core=%s already running; reconcile auth files", key)
                    try:
                        await maybe_await(driver.reconcile_runtime())
                    except Exception as exc:
                        logger.warning("supervisor openvpn reconcile failed: %s", exc)
                    continue
                logger.info("supervisor starting core=%s", key)
                await maybe_await(driver.enable())
            else:
                logger.info("supervisor enabling interfaces core=%s", key)
                report = await maybe_await(driver.enable())
                if isinstance(report, dict) and report.get("ok") is False:
                    logger.error("supervisor interface startup failed core=%s errors=%s", key, report.get("errors"))
        except Exception as exc:
            logger.warning("supervisor core=%s bootstrap failed: %s", key, exc)


async def stop_enabled_cores(settings: AgentSettings, registry: CoreRegistry, logger: logging.Logger) -> bool:
    """Stop managed runtime services without disabling their boot configuration."""
    from agent.ops import run_cmd
    from agent.xray_service import XRAY_UNIT

    async def stop_units(*units: str) -> bool:
        results = await gather_independent(*(
            run_cmd(["systemctl", "stop", unit], check=False, timeout=60) for unit in units
        ))
        return all(result.returncode in {0, 5} for result in results)

    async def stop_core(key: str) -> bool:
        driver = registry._drivers.get(key)
        if driver is None:
            return True
        try:
            if key == "xray":
                ok = await stop_units(XRAY_UNIT)
            elif key == "l2tp":
                ok = await stop_units("xl2tpd.service", "strongswan-starter.service", "ipsec.service")
            elif key == "openvpn":
                ok = bool((await driver.disable(persist=False)).get("ok"))
            elif driver.installed():
                ok = bool((await driver.disable()).get("ok"))
            else:
                return True
        except Exception:
            logger.exception("supervisor core=%s shutdown failed", key)
            return False
        if not ok:
            logger.error("supervisor core=%s could not stop all runtime services", key)
        return ok

    return all(await gather_independent(*(stop_core(key) for key in settings.cores())))


async def _refresh_boot_egress(settings, registry, logger: logging.Logger) -> None:
    """Rewrite egress before wg-quick so PostUp cannot sleep on a stale script.

    Also retarget an installed agent unit whose ExecStartPost runs that script
    inline. The running start is unaffected; the next start will not wait.
    """
    try:
        from agent.ops import relax_agent_start_post

        if await relax_agent_start_post():
            logger.info("supervisor retargeted agent ExecStartPost off peer-egress-apply.sh")
    except Exception as exc:
        logger.warning("supervisor agent unit refresh failed: %s", exc)

    store = getattr(registry, "store", None)
    data_dir = getattr(settings, "data_dir", None)
    try:
        from agent.support.host_address_persist import restore_persisted_addresses

        restored = await restore_persisted_addresses()
        if restored:
            logger.info("supervisor restored %s manual-node address(es)", len(restored))
    except Exception as exc:
        logger.warning("supervisor manual-node address restore failed: %s", exc)
    if store is None or not data_dir:
        return
    try:
        from agent.support.public_source_pin import rebuild_from_host

        xray = getattr(settings, "xray", None)
        await rebuild_from_host(store, getattr(xray, "config", None))
    except Exception as exc:
        logger.warning("supervisor xray public pin reapply failed: %s", exc)
    try:
        from agent.support.peer_egress import persist_peer_egress

        await persist_peer_egress(store, data_dir=data_dir, force_start=False, start_unit=False)
    except Exception as exc:
        logger.warning("supervisor egress script refresh failed: %s", exc)


def bootstrap_enabled_cores_sync(
    settings: AgentSettings,
    registry: CoreRegistry,
    log: logging.Logger | None = None,
) -> None:
    run_sync(bootstrap_enabled_cores(settings, registry, log))
