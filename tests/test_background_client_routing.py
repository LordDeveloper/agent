from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from agent.audit import AuditLog
from agent.config import AgentSettings
from agent.db import Store
from agent.drivers.l2tp import L2tpDriver
from agent.drivers.openvpn import OpenVpnDriver
from agent.support.egress_tasks import EgressScheduler


@pytest.mark.parametrize('core,driver_type', [('l2tp', L2tpDriver), ('openvpn', OpenVpnDriver)])
async def test_user_crud_commits_data_and_auth_without_waiting_for_routes(tmp_path, monkeypatch, core, driver_type):
    store = Store(tmp_path / 'db.sqlite')
    await store.open()
    try:
        driver = driver_type(AgentSettings(data_dir=str(tmp_path)), AuditLog(store), store)
        await store.put_doc(core, 'server', '1', {'id': '1', 'subnet': '10.90.0.0/16' if core == 'l2tp' else '10.8.0.0/24', 'users': []})
        auth, routes = [], []
        async def auth_files(*_args):
            auth.append(await store.get_doc(core, 'server', '1'))
        async def allocate(*_args, **_kwargs): return '10.90.128.2' if core == 'l2tp' else '10.8.0.2'
        monkeypatch.setattr(driver, '_write_chap_secrets' if core == 'l2tp' else '_apply_server_auth_files', auth_files)
        monkeypatch.setattr(driver, '_allocate_l2tp_address' if core == 'l2tp' else '_bind_user_address', allocate)
        async def apply(*_args, **_kwargs):
            routes.append(await store.get_doc(core, 'server', '1'))
            return {'ok': True}
        monkeypatch.setattr(driver, '_apply_peer_egress', apply)
        if core == 'l2tp':
            async def no_inline(*_args): raise AssertionError('inline kernel routing')
            monkeypatch.setattr(driver, '_apply_user_egress', no_inline)
        registry = SimpleNamespace(get=lambda _core: driver)
        api = EgressScheduler(registry, tmp_path)
        monkeypatch.setattr('agent.support.egress_tasks._scheduler', api)
        monkeypatch.setattr('agent.support.bandwidth._manager', None)
        user = await asyncio.wait_for(driver.add_user('1', {'id': 'n', 'email': 'n@test'}), 2)
        assert (await store.get_doc(core, 'server', '1'))['users'][0]['id'] == user['id']
        await asyncio.wait_for(driver.update_user('1', user['id'], {'name': 'updated'}), 2)
        assert (await store.get_doc(core, 'server', '1'))['users'][0]['name'] == 'updated'
        await asyncio.wait_for(driver.delete_user('1', user['id']), 2)
        assert not (await store.get_doc(core, 'server', '1')).get('users')
        assert len(auth) == 3 and routes == []
        assert api.status_for(core=core) == 'pending'
        # A fresh worker loads the queue and applies only current state, even
        # though the original create/update have already been superseded.
        worker = EgressScheduler(registry, tmp_path)
        worker.requeue_unfinished()
        await worker._drain(asyncio.Event())
        assert len(routes) == 1 and not routes[0].get('users')
        assert worker.status_for(core=core) == 'completed'
    finally:
        await store.close()


async def test_multiple_cores_cleanup_and_restart_survive_recovery(tmp_path):
    calls = []
    class Driver:
        def __init__(self, core): self.core = core
        async def list_interfaces(self): return [{'id': '1'}]
        async def _apply_all_configs(self): calls.append(('config', self.core))
        async def _ensure_services(self, **kw): calls.append(('restart', kw['only_ids']))
        async def _apply_pool_changes(self, ids): calls.append(('restart', ids))
        async def _apply_peer_egress(self, rows, drop_keys=None):
            calls.append((self.core, drop_keys))
            return {'ok': True}
    registry = SimpleNamespace(get=lambda core: Driver(core))
    api = EgressScheduler(registry, tmp_path)
    api.enqueue('wireguard', only_ids={'1'}, drop_keys=['deleted-peer'])
    api.enqueue('openvpn', restart_ids=['ov1'])
    api.enqueue('l2tp')
    worker = EgressScheduler(registry, tmp_path)
    worker.requeue_unfinished()
    await worker._drain(asyncio.Event())
    assert ('wireguard', ['deleted-peer']) in calls
    assert ('restart', ['ov1']) in calls
    assert ('openvpn', None) in calls and ('l2tp', None) in calls
    assert worker.status_for() == 'completed'


async def test_new_request_is_not_lost_when_old_worker_finishes(tmp_path):
    entered, release = asyncio.Event(), asyncio.Event()
    calls = []
    class Driver:
        async def _apply_peer_egress(self, rows, drop_keys=None):
            calls.append(True)
            if len(calls) == 1:
                entered.set()
                await release.wait()
            return {'ok': True}
    registry = SimpleNamespace(get=lambda _core: Driver())
    api, worker = EgressScheduler(registry, tmp_path), EgressScheduler(registry, tmp_path)
    api.enqueue('l2tp', 'old')
    assert worker.wake_from_disk()
    job = asyncio.create_task(worker._drain(asyncio.Event()))
    await entered.wait()
    api.enqueue('l2tp', 'new')
    release.set()
    await job
    restored = EgressScheduler(registry, tmp_path)
    assert {row['client_id'] for row in restored._tasks.values()} == {'old', 'new'}
    assert restored.status_for(['new']) == 'completed'
    assert len(calls) == 2


async def test_failed_kernel_verification_is_visible_and_retryable(tmp_path):
    class Driver:
        async def _apply_peer_egress(self, rows, drop_keys=None): return {'ok': False}
    queue = EgressScheduler(SimpleNamespace(get=lambda _core: Driver()), tmp_path, retry_delay=0)
    queue.enqueue('l2tp', 'n')
    await queue._drain(asyncio.Event())
    assert queue.status_for(['n']) == 'failed'
    assert next(iter(queue._tasks.values()))['last_error']


def _enqueue_process(root, number):
    EgressScheduler(SimpleNamespace(), root).enqueue('openvpn', str(number))


def test_concurrent_api_processes_do_not_overwrite_jobs(tmp_path):
    import multiprocessing
    context = multiprocessing.get_context('fork')
    processes = [context.Process(target=_enqueue_process, args=(tmp_path, i)) for i in range(6)]
    for process in processes: process.start()
    for process in processes:
        process.join(timeout=5)
        assert process.exitcode == 0
    loaded = EgressScheduler(SimpleNamespace(), tmp_path)
    assert len(loaded._tasks) == 6 and loaded.generation == 6


async def test_foreground_response_reports_pending_routing(tmp_path, monkeypatch):
    from agent.support.bandwidth import with_provisioning
    from agent.api.status import status_routing
    queue = EgressScheduler(SimpleNamespace(), tmp_path)
    monkeypatch.setattr('agent.support.egress_tasks._scheduler', queue)
    monkeypatch.setattr('agent.support.bandwidth._manager', None)
    queue.enqueue('openvpn', 'n')
    response = with_provisioning({'success': True}, 'n', core='openvpn')
    assert response['data_status'] == 'completed'
    assert response['provisioning_status'] == 'pending'
    assert response['background_tasks']['routing'] == 'pending'
    report = await status_routing(SimpleNamespace(), core='openvpn', client_id='n')
    assert report['status'] == 'pending' and report['tasks'][0]['client_id'] == 'n'


async def test_pool_growth_worker_does_not_rewrite_auth_or_enqueue_itself(tmp_path, monkeypatch):
    from agent.drivers import openvpn
    system = tmp_path / 'system'
    (system / 'main').mkdir(parents=True)
    passwd = system / 'main' / 'passwd'
    passwd.write_text('foreground-auth')
    monkeypatch.setattr(openvpn, '_SYSTEM_SERVER_ROOT', system)
    store = Store(tmp_path / 'db.sqlite')
    await store.open()
    try:
        driver = OpenVpnDriver(AgentSettings(data_dir=str(tmp_path), openvpn_config_dir=str(tmp_path / 'staging')), AuditLog(store), store)
        await store.put_doc('openvpn', 'server', '1', {'id': '1', 'name': 'main', 'subnet': '10.8.0.0/16', 'users': []})
        calls = []
        async def restart(**kwargs): calls.append(kwargs['only_ids'])
        async def dns(): return ['1.1.1.1']
        async def route(*_args, **_kwargs): return {'ok': True}
        monkeypatch.setattr(driver, '_ensure_services', restart)
        monkeypatch.setattr(driver, '_apply_peer_egress', route)
        monkeypatch.setattr('agent.dns_leak.preferred_client_dns', dns)
        api = EgressScheduler(SimpleNamespace(get=lambda _core: driver), tmp_path)
        monkeypatch.setattr('agent.support.egress_tasks._scheduler', api)
        api.enqueue('openvpn', restart_ids=['1'])
        worker = EgressScheduler(api.registry, tmp_path)
        worker.requeue_unfinished()
        await worker._drain(asyncio.Event())
        assert calls == [['1']]
        assert passwd.read_text() == 'foreground-auth'
        assert (system / 'main.conf').is_file()
        assert worker.status_for(core='openvpn') == 'completed'
        assert worker.generation == 1 and not worker._wake.is_set()
    finally:
        await store.close()


async def test_routing_status_is_scoped_to_the_request_owner(tmp_path, monkeypatch):
    from agent.auth_scope import current_scope, request_isolated, set_current_scope, set_request_isolation
    from agent.api.status import status_routing
    previous_scope, previous_isolation = current_scope(), request_isolated()
    queue = EgressScheduler(SimpleNamespace(), tmp_path)
    monkeypatch.setattr('agent.support.egress_tasks._scheduler', queue)
    try:
        set_request_isolation(True)
        set_current_scope('first')
        queue.enqueue('l2tp')
        set_current_scope('second')
        queue.enqueue('l2tp')
        assert len(queue._tasks) == 2
        report = await status_routing(SimpleNamespace(), core='l2tp', client_id=None)
        assert len(report['tasks']) == 1 and report['tasks'][0]['scope'] == 'second'
    finally:
        set_current_scope(previous_scope)
        set_request_isolation(previous_isolation)


async def test_nested_companion_work_does_not_enqueue_the_worker_again(tmp_path, monkeypatch):
    from agent.support.egress_tasks import schedule_egress
    calls = []
    l2tp = L2tpDriver.__new__(L2tpDriver)
    async def inner(*_args, **_kwargs):
        calls.append('l2tp')
        return {'ok': True}
    monkeypatch.setattr(l2tp, '_apply_peer_egress', inner)
    monkeypatch.setattr('agent.support.bandwidth._manager', None)
    class Driver:
        async def _apply_peer_egress(self, rows, drop_keys=None):
            await l2tp._sync_peer_egress(drop_keys=drop_keys)
            return {'ok': True}
    api = EgressScheduler(SimpleNamespace(get=lambda _core: Driver()), tmp_path)
    monkeypatch.setattr('agent.support.egress_tasks._scheduler', api)
    api.enqueue('wireguard', 'n')
    worker = EgressScheduler(api.registry, tmp_path)
    worker.requeue_unfinished()
    await worker._drain(asyncio.Event())
    assert calls == ['l2tp'] and worker.generation == 1
    assert worker.status_for(['n']) == 'completed'
    schedule_egress('l2tp', 'next')
    assert api.generation == 2  # worker context was reset before the next request


async def test_later_successful_core_reconcile_clears_an_older_failure(tmp_path):
    report = {'ok': False}
    class Driver:
        async def _apply_peer_egress(self, rows, drop_keys=None): return report
    queue = EgressScheduler(SimpleNamespace(get=lambda _core: Driver()), tmp_path, retry_delay=0)
    queue.enqueue('l2tp', 'n')
    await queue._drain(asyncio.Event())
    assert queue.status_for(['n'], core='l2tp') == 'failed'
    report['ok'] = True
    queue.enqueue('l2tp')
    await queue._drain(asyncio.Event())
    assert queue.status_for(['n'], core='l2tp') == 'completed'


async def test_committed_pool_growth_is_recovered_even_without_a_queue_job(tmp_path, monkeypatch):
    store = Store(tmp_path / 'db.sqlite')
    await store.open()
    try:
        driver = OpenVpnDriver(AgentSettings(data_dir=str(tmp_path)), AuditLog(store), store)
        await store.put_doc('openvpn', 'server', '1', {'id': '1', 'subnet': '10.8.0.0/16',
                                                    '_pending_pool_subnet': '10.8.0.0/16'})
        calls = []
        async def apply_pool(ids):
            calls.extend(ids)
            await store.put_doc('openvpn', 'pool_runtime', '1', {'subnet': '10.8.0.0/16'})
        async def reconcile(*_args, **_kwargs): return {'ok': True}
        async def interfaces(): return []
        monkeypatch.setattr(driver, '_apply_pool_changes', apply_pool)
        monkeypatch.setattr(driver, '_egress_interfaces', interfaces)
        monkeypatch.setattr('agent.support.peer_egress.reconcile_core_egress', reconcile)
        await driver._apply_peer_egress()
        await driver._apply_peer_egress()
        assert calls == ['1']
    finally:
        await store.close()
