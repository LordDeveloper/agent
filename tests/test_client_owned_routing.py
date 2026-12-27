from __future__ import annotations

import asyncio
import json
from copy import deepcopy

import pytest
from sqlalchemy import event

from agent.auth_scope import current_scope, set_current_scope, request_isolated, set_request_isolation
from agent.errors import AgentError
from agent.support.client_routing import ClientRoutingState, apply, save_clients, reconcile_loop, public_status, _signal
from tests.fake_xray import FakeXrayHttpClient
from tests.test_client_persistence import _xray

UUID = '11111111-1111-4111-8111-111111111111'


def client(tag='exit-a', **changes):
    return {'id': UUID, 'node_id': 'panel-id', 'email': 'one@x',
            'routing': {'outbound': {'tag': tag, 'protocol': 'freedom', 'settings': {}}}, **changes}


def persist_routing(fake, path, monkeypatch):
    calls = []
    def save():
        data = json.loads(path.read_text())
        data['outbounds'] = deepcopy(fake._outbounds)
        data['routing'] = {'rules': deepcopy(fake._rules), **getattr(fake, '_routing_extras', {})}
        path.write_text(json.dumps(data))
    for name in ['add_outbounds', 'edit_outbounds', 'replace_rules']:
        original = getattr(fake, name)
        def wrap(*args, _name=name, _original=original, **kwargs):
            calls.append(_name)
            result = _original(*args, **kwargs)
            save()
            return result
        monkeypatch.setattr(fake, name, wrap)
    return calls


async def test_one_client_mutation_saves_routing_and_worker_applies_and_deletes(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, path = await _xray(tmp_path, fake)
    calls = persist_routing(fake, path, monkeypatch)
    try:
        made = await driver.add_client(1, client())
        assert made['node_id'] == 'panel-id'
        assert calls == [], 'routing ran on the foreground CRUD request'
        assert ClientRoutingState(tmp_path).rows()[0]['routing']['outbound']['tag'] == 'exit-a'
        assert await apply(driver) == {'ok': True}
        rules = fake.list_rules()
        assert rules[0]['user'] == ['one@x'] and rules[0]['inboundTag'] == ['inbound-1']
        assert rules[0]['outboundTag'] == 'exit-a'
        assert await driver.delete_client(1, UUID)
        assert fake.list_rules(), 'route cleanup should be asynchronous'
        # A fresh worker/state reader must recover the delete without Netinja.
        assert any(row['deleted'] for row in ClientRoutingState(tmp_path).rows())
        await apply(driver)
        assert fake.list_rules() == []
        assert fake.list_outbounds(), 'shared outbound must survive deleting one client'
    finally:
        await store.close()


async def test_delayed_create_and_old_protocol_delete_cannot_override_latest_assignment(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, path = await _xray(tmp_path, fake)
    persist_routing(fake, path, monkeypatch)
    try:
        await driver.add_client(1, client())
        state = ClientRoutingState(tmp_path)
        old = state.rows()[0]
        state.upsert(current_scope(), 'inbound-2', client('exit-b'))
        state.remove(current_scope(), ['panel-id', 'one@x'], 'inbound-1')
        state.complete(old)
        latest = state.rows()[0]
        assert latest['inbound'] == 'inbound-2' and not latest['deleted']
        assert latest.get('applied') != latest['version']
        await apply(driver)
        assert fake.list_rules()[0]['inboundTag'] == ['inbound-2']
        assert fake.list_rules()[0]['outboundTag'] == 'exit-b'
    finally:
        await store.close()


async def test_group_migration_preserves_other_users_ads_and_rule_priority(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, path = await _xray(tmp_path, fake)
    persist_routing(fake, path, monkeypatch)
    original = [
        {'type': 'field', 'tag': 'default', 'network': 'tcp,udp', 'outboundTag': 'direct'},
        {'type': 'field', 'tag': 'ads-block', 'user': ['one@x', 'other@x'], 'domain': ['domain:ads.example'], 'outboundTag': 'blocked'},
        {'type': 'field', 'tag': 'route-node:9', 'user': ['one@x', 'other@x'], 'outboundTag': 'old'},
    ]
    fake.replace_rules(original, domainStrategy='AsIs')
    try:
        payload = client()
        payload['routing']['ads_domains'] = ['domain:ads.example']
        await driver.add_client(1, payload)
        await apply(driver)
        rules = fake.list_rules()
        legacy = {row['tag']: row for row in rules if not row['tag'].startswith('agent-client:')}
        assert legacy['route-node:9']['user'] == ['other@x']
        assert legacy['ads-block']['user'] == ['other@x']
        assert rules[-1]['tag'] == 'default'
        assert rules[0]['domain'] == ['domain:ads.example']
        assert json.loads(path.read_text())['routing']['domainStrategy'] == 'AsIs'
        # An idle periodic reconciliation must not rewrite healthy rules/outbounds.
        async def forbidden(*args, **kwargs): raise AssertionError('idle routing rewrite')
        monkeypatch.setattr(driver, 'replace_rules', forbidden)
        await apply(driver)
    finally:
        await store.close()


async def test_unchanged_routing_on_quota_update_does_not_schedule_a_rewrite(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, path = await _xray(tmp_path, fake)
    calls = persist_routing(fake, path, monkeypatch)
    try:
        await driver.add_client(1, client())
        await apply(driver)
        state = ClientRoutingState(tmp_path)
        previous = state.rows()[0]['version']
        calls.clear()
        result = await driver.batch_clients(1, [client(volume=1000)])
        assert result['routing_status'] == 'completed'
        assert state.rows()[0]['version'] == previous
        await apply(driver)
        assert calls == []
    finally:
        await store.close()



async def test_routing_batches_distinct_outbounds_and_shared_ads_sink(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, path = await _xray(tmp_path, fake)
    calls = persist_routing(fake, path, monkeypatch)
    try:
        for index, tag in enumerate(('exit-a', 'exit-b', 'exit-a')):
            row = client(tag, node_id=f'panel-{index}', email=f'user-{index}@x')
            row['routing']['ads_domains'] = ['domain:ads.example']
            await save_clients(driver, 'inbound-1', [row])
        assert await apply(driver) == {'ok': True}
        assert calls == ['add_outbounds', 'replace_rules']
        assert {row['tag'] for row in fake.list_outbounds()} >= {'exit-a', 'exit-b'}
        assert sum(row['tag'].startswith('agent-block:') for row in fake.list_outbounds()) == 1
        assert len(fake.list_rules()) == 6
    finally:
        await store.close()

async def test_bad_routing_is_rejected_before_credentials_change(tmp_path):
    fake = FakeXrayHttpClient()
    store, driver, _ = await _xray(tmp_path, fake)
    try:
        with pytest.raises(AgentError):
            await driver.add_client(1, client(routing={'outbound': {'tag': 'direct'}}))
        assert fake.list_users('inbound-1') == []
    finally:
        await store.close()


async def test_routing_failure_is_durable_and_retryable(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, path = await _xray(tmp_path, fake)
    persist_routing(fake, path, monkeypatch)
    try:
        await driver.add_client(1, client())
        original = driver.replace_rules
        async def unavailable(*args, **kwargs): raise AgentError('UPSTREAM_TIMEOUT', 'busy', 503)
        monkeypatch.setattr(driver, 'replace_rules', unavailable)
        with pytest.raises(AgentError): await apply(driver)
        assert all(row.get('applied') != row['version'] for row in ClientRoutingState(tmp_path).rows())
        monkeypatch.setattr(driver, 'replace_rules', original)
        await apply(driver)
        assert all(row.get('applied') == row['version'] for row in ClientRoutingState(tmp_path).rows())
    finally:
        await store.close()


async def test_delete_uses_one_writer_transaction_for_metadata_and_audit(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, _ = await _xray(tmp_path, fake)
    try:
        await driver.add_client(1, client())
        statements = []
        records = []
        writes = []
        from contextlib import asynccontextmanager
        original_writing = store._documents._runtime.writing
        @asynccontextmanager
        async def writing():
            writes.append(True)
            async with original_writing() as session:
                yield session
        monkeypatch.setattr(store._documents._runtime, 'writing', writing)
        engine = store._documents._runtime._write_engine.sync_engine
        def record(_conn, _cursor, statement, params, _ctx, _many):
            statements.append(statement)
            records.append((statement, params))
        event.listen(engine, 'before_cursor_execute', record)
        await driver.delete_client(1, UUID)
        event.remove(engine, 'before_cursor_execute', record)
        import sqlite3
        query, params = next((sql, values) for sql, values in records if sql.startswith('SELECT clients.id'))
        with sqlite3.connect(tmp_path / 'agent.db') as connection:
            plan = connection.execute('EXPLAIN QUERY PLAN ' + query, params).fetchall()
        assert not any('SCAN clients' in str(row) for row in plan), plan
        assert writes == [True]
        assert sum('INSERT INTO audit_log' in item for item in statements) == 1
        assert sum('DELETE FROM clients' in item for item in statements) == 1
        assert await store.get_doc('xray', 'client_quota', 'panel-id') is None
    finally:
        await store.close()


async def test_worker_observes_durable_cross_process_wakeup(tmp_path, monkeypatch):
    from types import SimpleNamespace
    fake = FakeXrayHttpClient()
    store, driver, path = await _xray(tmp_path, fake)
    persist_routing(fake, path, monkeypatch)
    stop = asyncio.Event()
    task = asyncio.create_task(reconcile_loop(SimpleNamespace(get=lambda core: driver), driver.settings, stop))
    async def until(predicate):
        async def poll():
            while not predicate():
                await asyncio.sleep(.02)
        await asyncio.wait_for(poll(), 3)
    try:
        await asyncio.sleep(.15)
        state = ClientRoutingState(tmp_path)
        # Simulate another API process: only files change, no in-process signal.
        state.upsert(current_scope(), 'inbound-1', client())
        _signal(state)
        await until(lambda: fake.list_rules())
        state.remove(current_scope(), ['panel-id'], 'inbound-1')
        _signal(state)
        await until(lambda: not fake.list_rules() and not state.rows())
        assert state.rows() == [], 'completed tombstones must not accumulate forever'
    finally:
        stop.set()
        await asyncio.wait_for(task, 2)
        await store.close()


async def test_scoped_clients_do_not_change_foreign_group_or_outbound(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, path = await _xray(tmp_path, fake)
    persist_routing(fake, path, monkeypatch)
    try:
        data = json.loads(path.read_text())
        for inbound_id in [1, 2]:
            inbound = deepcopy(data['inbounds'][0])
            inbound['tag'] = f'inbound-{inbound_id}'
            inbound['settings']['clients'] = [{'id': UUID, 'email': 'one@x'}]
            if inbound_id == 1: data['inbounds'] = [inbound]
            else: data['inbounds'].append(inbound)
        data['outbounds'] = [{'tag': 'exit-a', 'protocol': 'freedom', 'settings': {'domainStrategy': 'AsIs'}}]
        data['routing'] = {'rules': [{'type': 'field', 'tag': 'route-node:other', 'user': ['one@x'], 'outboundTag': 'exit-a'}]}
        path.write_text(json.dumps(data))
        fake._outbounds = deepcopy(data['outbounds'])
        fake._rules = deepcopy(data['routing']['rules'])
        await store.bind_resource_scope('xray', 'inbound', 'inbound-1', 'scope-a')
        await store.bind_resource_scope('xray', 'inbound', 'inbound-2', 'scope-b')
        state = ClientRoutingState(tmp_path)
        state.upsert('scope-a', 'inbound-1', client())
        await apply(driver)
        assert next(row for row in fake.list_rules() if row['tag'] == 'route-node:other')['user'] == ['one@x']
        assert next(row for row in fake.list_outbounds() if row['tag'] == 'exit-a') == data['outbounds'][0]
        owned = next(row for row in fake.list_rules() if row['tag'].startswith('agent-client:'))
        assert owned['outboundTag'].startswith('agent-outbound:')
        previous_scope, previous_isolation = current_scope(), request_isolated()
        try:
            set_current_scope('scope-b')
            set_request_isolation(True)
            assert (await public_status(tmp_path))['tasks'] == []
        finally:
            set_current_scope(previous_scope)
            set_request_isolation(previous_isolation)
    finally:
        await store.close()


async def test_peer_dns_setup_is_agent_work_and_not_repeated_for_unchanged_layout(monkeypatch):
    from agent.support.peer_egress import ensure_client_ads_dns, _ads_dns_layouts
    calls = []
    async def ensure():
        calls.append(True)
        return {'ok': True}
    monkeypatch.setattr('agent.ads_block.ads_block_ensure', ensure)
    rows = [{'name': 'wg-client-policy-test', 'peers': [{'ads_block': True, 'is_enabled': True}]}]
    try:
        await ensure_client_ads_dns('wireguard', rows)
        await ensure_client_ads_dns('wireguard', rows)
        assert calls == [True]
        rows.append({'name': 'wg-client-policy-test-2', 'peers': []})
        await ensure_client_ads_dns('wireguard', rows)
        assert calls == [True, True]
    finally:
        for item in list(_ads_dns_layouts):
            if any('wg-client-policy-test' in str(part) for part in item):
                _ads_dns_layouts.discard(item)


async def test_partial_batch_delete_keeps_failed_client_data(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, _ = await _xray(tmp_path, fake)
    try:
        await driver.add_client(1, client())
        other = client(id='22222222-2222-4222-8222-222222222222', node_id='second-panel', email='two@x')
        await driver.add_client(1, other)
        original = fake.remove_users
        def remove(tag, emails):
            if 'two@x' in emails:
                raise AgentError('VALIDATION_ERROR', 'second client rejected', 422)
            return original(tag, emails)
        monkeypatch.setattr(fake, 'remove_users', remove)
        result = await driver.batch_remove_clients(1, emails=['one@x', 'two@x'])
        assert result['succeeded'] == 1 and result['failed'] == 1
        assert await store.get_doc('xray', 'client_quota', 'second-panel') is not None
        assert fake.list_users('inbound-1', 'two@x')
        assert not ClientRoutingState(tmp_path).lookup(current_scope(), 'two@x').get('deleted')
    finally:
        await store.close()
