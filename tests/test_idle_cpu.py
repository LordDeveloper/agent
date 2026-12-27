"""Cross-process status updates must not keep scheduling more kernel work."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from agent.models import CoreInfo
from agent.registry import CoreRegistry
from agent.support.bandwidth import BandwidthManager
from agent.support.egress_tasks import EgressScheduler
from agent.support.quota import enforce_driver_quotas
from agent.config import AgentSettings
from agent.traffic_worker import sample_rest_seconds


async def test_routing_status_does_not_feed_back_into_the_queue(tmp_path):
    calls = []
    class Driver:
        async def _apply_peer_egress(self, rows, drop_keys=None):
            calls.append(rows)
    registry = SimpleNamespace(get=lambda _core: Driver())
    worker = EgressScheduler(registry, tmp_path)
    api = EgressScheduler(registry, tmp_path)
    api.enqueue("wireguard", "peer-a")
    assert worker.wake_from_disk()
    generation = worker.generation
    await worker._drain(asyncio.Event())
    for _ in range(100):
        assert not worker.wake_from_disk()
    assert len(calls) == 1
    assert worker.generation == generation
    assert api.status_for(["peer-a"]) == "completed"
    api.enqueue("wireguard", "peer-b")
    assert worker.wake_from_disk()
    await worker._drain(asyncio.Event())
    assert len(calls) == 2
    assert worker._tasks["wireguard:default:peer-a"]["status"] == "completed"
    assert not worker.wake_from_disk()


async def test_bandwidth_status_does_not_feed_back_into_the_queue(tmp_path):
    worker = BandwidthManager(None, tmp_path)
    api = BandwidthManager(None, tmp_path)
    calls = []
    async def apply():
        calls.append(True)
        return {"state": "active"}
    worker._run = apply
    api.apply({"id": "peer-a"}, core="wireguard")
    assert worker.wake_from_disk()
    generation = worker.generation
    await worker._drain(asyncio.Event())
    for _ in range(100):
        assert not worker.wake_from_disk()
    assert len(calls) == 1
    assert worker.generation == generation
    api.apply({"id": "peer-b"}, core="wireguard")
    assert worker.wake_from_disk()
    assert worker._tasks["peer-a"]["status"] == "completed"
    await worker._drain(asyncio.Event())
    assert len(calls) == 2
    assert not worker.wake_from_disk()


@pytest.mark.parametrize("interval,elapsed,rest", [(5, 0, 5), (5, 1, 4), (5, 5, 5), (5, 30, 30), (1, 0.9, 1)])
def test_sampling_reserves_rest_even_when_overloaded(interval, elapsed, rest):
    assert sample_rest_seconds(interval, elapsed) == rest


async def test_health_poll_burst_shares_one_set_of_subprocess_probes():
    registry = CoreRegistry.__new__(CoreRegistry)
    registry._read_cache, registry._read_flights = {}, {}
    registry._read_ttl = 3
    driver = SimpleNamespace(key="xray")
    registry._drivers = {"xray": driver}
    calls = []
    async def probe(_driver):
        calls.append(True)
        await asyncio.sleep(0)
        return CoreInfo(key="xray", label="Xray", installed=True, running=True,
                        version="test", capabilities=[], enabled=True)
    registry._info = probe
    reports = await asyncio.gather(
        *(registry.list_cores() for _ in range(30)),
        *(registry.core_info(driver) for _ in range(30)),
    )
    assert len(calls) == 1
    reports[0][0].version = "mutated"
    assert (await registry.list_cores())[0].version == "test"
    registry.invalidate_core_health("xray")
    await registry.list_cores()
    assert len(calls) == 2


async def test_panel_owned_xray_quota_checks_disable_without_dumping_traffic(monkeypatch):
    class Driver:
        key = "xray"
        disabled = []
        async def running(self): return True
        async def usage_snapshot(self): raise AssertionError("unnecessary counters")
        async def _disabled_docs(self): return [{"id": "off", "is_enabled": False}]
        async def list_quota_inbounds(self):
            return [{"id": 1, "clients": [{"id": "off"}, {"id": "on", "volume": 10}]}]
        def _clients_of(self, row): return row["clients"]
        async def batch_clients(self, inbound_id, clients, mode):
            self.disabled.extend(clients)
    driver = Driver()
    monkeypatch.setattr("agent.support.quota._quota_settings", AgentSettings(enforce_local_volume_quota=False))
    assert await enforce_driver_quotas(driver) == 1
    assert [row["id"] for row in driver.disabled] == ["off"]



async def test_panel_owned_quota_skips_xray_when_no_disabled_clients_need_work(monkeypatch):
    class Driver:
        key = "xray"
        async def running(self):
            raise AssertionError("an idle reconcile must not poll Xray")
        async def _disabled_docs(self):
            return [{"email": "already-removed", "is_enabled": False}]
        async def list_panel_disabled_inbounds(self, keys):
            assert keys == {"already-removed"}
            return []

    monkeypatch.setattr("agent.support.quota._quota_settings", AgentSettings(enforce_local_volume_quota=False))
    assert await enforce_driver_quotas(Driver()) == 0


async def test_pending_endpoint_skips_sample_age_lookup_in_split_mode():
    from agent.traffic.service import TrafficService
    traffic = TrafficService.__new__(TrafficService)

    async def forbidden():
        raise AssertionError("worker-owned traffic only")

    traffic.last_sample_age_ms = forbidden
    registry = SimpleNamespace(settings=AgentSettings(traffic_schedule_sample_on_get=False))
    assert not await traffic.ensure_sample_fresh(registry, max_sample_age_ms=1000)

async def test_worker_watcher_does_not_requeue_completed_routing(tmp_path, monkeypatch):
    from agent.worker import watch_task_files
    calls, applied = [], asyncio.Event()
    class Driver:
        async def _apply_peer_egress(self, rows, drop_keys=None):
            calls.append(True)
            applied.set()
    registry = SimpleNamespace(get=lambda _core: Driver(), enabled_drivers=lambda: [])
    scheduler = EgressScheduler(registry, tmp_path)
    api = EgressScheduler(registry, tmp_path)
    monkeypatch.setattr("agent.support.egress_tasks.get_scheduler", lambda: scheduler)
    monkeypatch.setattr("agent.support.bandwidth.get_manager", lambda: None)
    stop = asyncio.Event()
    watcher = asyncio.create_task(watch_task_files(SimpleNamespace(data_dir=tmp_path), stop))
    consumer = asyncio.create_task(scheduler.serve(stop))
    try:
        await asyncio.sleep(0)
        api.enqueue("wireguard", "peer-a")
        await asyncio.wait_for(applied.wait(), timeout=3)
        await asyncio.sleep(1.2)  # let the watcher see the completion-file write
        assert len(calls) == 1
    finally:
        stop.set()
        await asyncio.gather(watcher, consumer)


@pytest.mark.parametrize("users", [[], [{"id": "off", "is_enabled": False}]])
async def test_empty_l2tp_snapshot_does_not_poll_ppp(users):
    from agent.drivers.l2tp import L2tpDriver
    driver = L2tpDriver.__new__(L2tpDriver)
    async def servers(): return [{"id": "1", "users": users}]
    async def forbidden(): raise AssertionError("no enabled users: unnecessary PPP scan")
    driver.list_servers = servers
    driver._collect_ppp_sessions = forbidden
    snapshot = await driver.usage_snapshot()
    assert len(snapshot.inbounds) == 1
    assert snapshot.inbounds[0].clients == []
