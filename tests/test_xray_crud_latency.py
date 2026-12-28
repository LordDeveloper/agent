"""Client writes must not wait for global Xray health or full-user dumps."""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from agent.auth_scope import current_scope, request_isolated, set_current_scope, set_request_isolation
from agent.config import AgentSettings, XraySettings
from agent.drivers.xray import XrayDriver
from agent.drivers.xray_http import XrayHttpClient
from agent.errors import AgentError
from tests.fake_xray import FakeXrayHttpClient
from tests.test_client_persistence import _xray

PROTO = '11111111-1111-4111-8111-111111111111'


async def test_crud_bypasses_30_second_system_and_global_users_endpoints(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, config = await _xray(tmp_path, fake)
    try:
        fake.add_users('inbound-1', [{'id': f'00000000-0000-4000-8000-{i:012d}', 'email': f'other-{i}@x'} for i in range(500)])
        await driver.add_client(1, {'id': PROTO, 'node_id': 'panel-node', 'client_link_uuid': PROTO, 'email': 'one@x'})
        calls = []
        original = fake.list_users
        async def slow_system():
            calls.append('system')
            await asyncio.sleep(30)
            return {}
        async def users(tag, email=None):
            calls.append(('users', email))
            if email is None:
                await asyncio.sleep(30)
            return original(tag, email)
        monkeypatch.setattr(fake, 'system', slow_system)
        monkeypatch.setattr(fake, 'list_users', users)
        created = await asyncio.wait_for(driver.add_client(1, {'id': '22222222-2222-4222-8222-222222222222', 'email': 'new@x'}), 1)
        assert created['email'] == 'new@x'
        changed = await asyncio.wait_for(driver.update_client(1, 'panel-node', {'level': 1}), 1)
        assert changed['node_id'] == 'panel-node'
        assert original('inbound-1', 'one@x')[0]['id'] == PROTO
        assert await asyncio.wait_for(driver.delete_client(1, PROTO), 1)
        assert not original('inbound-1', 'one@x')
        assert await store.get_doc('xray', 'client_quota', 'panel-node') is None
        assert all(call != 'system' and call != ('users', None) for call in calls)
        assert 'one@x' not in [row['email'] for row in json.loads(config.read_text())['inbounds'][0]['settings']['clients']]
    finally:
        await store.close()


async def test_small_batch_create_and_delete_use_only_targeted_user_reads(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, _ = await _xray(tmp_path, fake)
    try:
        original = fake.list_users
        def filtered(tag, email=None):
            assert email is not None, 'full-user enumeration on batch CRUD'
            return original(tag, email)
        monkeypatch.setattr(fake, 'list_users', filtered)
        clients = [{'id': f'00000000-0000-4000-8000-{i:012d}', 'email': f'c-{i}@x'} for i in range(3)]
        created = await driver.batch_clients(1, clients)
        assert created['succeeded'] == 3
        deleted = await driver.batch_remove_clients(1, emails=[row['email'] for row in clients])
        assert deleted['succeeded'] == 3
        assert all(not original('inbound-1', row['email']) for row in clients)
    finally:
        await store.close()


@pytest.mark.parametrize('emails', [['one@x'], ['one@x', 'two@x']])
async def test_upstream_delete_timeout_does_not_repeat_the_write(emails):
    calls = []
    class Api:
        async def remove_users(self, tag, rows):
            calls.append(rows)
            raise AgentError('UPSTREAM_TIMEOUT', 'write outcome unknown', 503)
    driver = XrayDriver(AgentSettings(), None, None, client=Api())
    errors = []
    assert await driver._remove_live_clients('inbound-1', emails, errors) == set()
    assert calls == [emails] and len(errors) == len(emails)


async def test_http_timeout_is_classified_as_timeout():
    async def transport(_request): raise httpx.ReadTimeout('busy upstream')
    api = XrayHttpClient(XraySettings(api_base='http://xray'), transport=httpx.MockTransport(transport))
    try:
        with pytest.raises(AgentError) as error:
            await api.remove_users('inbound-1', ['one@x'])
        assert error.value.code == 'UPSTREAM_TIMEOUT'
        assert error.value.status == 503
    finally:
        await api.aclose()


async def test_real_http_client_resolves_credentials_without_system_ping(tmp_path, monkeypatch):
    path = tmp_path / 'xray.json'
    path.write_text(json.dumps({'httpapi': {'listen': '127.0.0.1:8080', 'username': 'first', 'password': 'test'}}))
    calls = []
    async def transport(request):
        calls.append(request.url.path)
        assert request.url.path != '/api/stats/sys'
        return httpx.Response(200, json={'status': 'ok'})
    factory = XrayHttpClient
    clients = []
    def create(settings):
        result = factory(settings, transport=httpx.MockTransport(transport))
        clients.append(result)
        return result
    monkeypatch.setattr('agent.drivers.xray.XrayHttpClient', create)
    driver = XrayDriver(AgentSettings(xray_config=str(path)), None, None)
    try:
        await driver._api_call('remove_users', 'inbound-1', ['one@x'])
        await driver._api_call('remove_users', 'inbound-1', ['two@x'])
        assert len(clients) == 1
        path.write_text(json.dumps({'httpapi': {'listen': '127.0.0.1:8080', 'username': 'second', 'password': 'new-test'}}))
        await driver._api_call('remove_users', 'inbound-1', ['three@x'])
        assert len(clients) == 2 and clients[0]._client.is_closed
        assert calls == ['/api/inbounds/users/remove'] * 3
        assert clients[-1].settings.username == 'second'
    finally:
        for client in clients:
            await client.aclose()


async def test_delete_checks_scope_before_mutating_runtime(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, _ = await _xray(tmp_path, fake)
    scope, isolated = current_scope(), request_isolated()
    try:
        await driver.add_client(1, {'id': PROTO, 'email': 'one@x'})
        await store.bind_resource_scope('xray', 'inbound', 'inbound-1', 'owner')
        set_request_isolation(True)
        set_current_scope('other')
        async def forbidden(*_args, **_kwargs): raise AssertionError('unauthorized mutation')
        monkeypatch.setattr(fake, 'remove_users', forbidden)
        with pytest.raises(AgentError) as error:
            await driver.delete_client(1, PROTO)
        assert error.value.status == 404
        assert fake.list_users('inbound-1', 'one@x')
    finally:
        set_current_scope(scope)
        set_request_isolation(isolated)
        await store.close()


async def test_alias_cleanup_does_not_load_all_quota_or_disabled_documents(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, _ = await _xray(tmp_path, fake)
    try:
        await store.put_doc('xray', 'client_quota', 'node', {'node_id': 'node', 'id': 'node', 'email': 'one@x', 'client_link_uuid': PROTO})
        await store.put_doc('xray', 'xray_disabled_client', 'disabled', {'id': 'disabled', 'email': 'old@x', 'password': 'password-alias'})
        async def forbidden(*_args): raise AssertionError('full document enumeration')
        monkeypatch.setattr(store, 'list_docs', forbidden)
        await driver._forget_disabled_keys(['password-alias'])
        assert await store.get_doc('xray', 'xray_disabled_client', 'disabled') is None
        await driver._forget_client_keys([PROTO, 'one@x'])
        assert await store.get_doc('xray', 'client_quota', 'node') is None
    finally:
        await store.close()


async def test_verification_timeout_does_not_rewrite_an_entire_inbound(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, _ = await _xray(tmp_path, fake)
    try:
        writes = []
        async def unavailable(*_args, **_kwargs):
            raise AgentError('UPSTREAM_TIMEOUT', 'verification timed out', 503)
        async def forbidden_repair(*_args, **_kwargs):
            writes.append('rewrite')
            raise AssertionError('verification failure triggered a full inbound rewrite')
        monkeypatch.setattr(fake, 'list_users', unavailable)
        monkeypatch.setattr(driver, '_commit_clients_to_inbound', forbidden_repair)
        with pytest.raises(AgentError, match='verification timed out'):
            await driver._apply_clients_bulk('add', 'inbound-1', [{'id': PROTO, 'email': 'one@x'}],
                                            [{'id': PROTO, 'email': 'one@x'}],
                                            protocol='vless', inbound_settings={})
        assert writes == []
    finally:
        await store.close()


@pytest.mark.parametrize('operation', ['add', 'verify'])
async def test_batch_timeout_never_splits_into_more_writes(tmp_path, monkeypatch, operation):
    fake = FakeXrayHttpClient()
    store, driver, _ = await _xray(tmp_path, fake)
    calls = []
    original_add = fake.add_users
    async def add(tag, rows, **kwargs):
        calls.append(len(rows))
        if operation == 'add':
            raise AgentError('UPSTREAM_TIMEOUT', 'write outcome unknown', 503)
        return original_add(tag, rows, **kwargs)
    async def unavailable(*_args, **_kwargs):
        raise AgentError('UPSTREAM_TIMEOUT', 'verification timed out', 503)
    monkeypatch.setattr(fake, 'add_users', add)
    if operation == 'verify':
        monkeypatch.setattr(fake, 'list_users', unavailable)
    try:
        clients = [{'id': f'00000000-0000-4000-8000-{i:012d}', 'email': f'timeout-{i}@x'} for i in range(3)]
        result = await driver.batch_clients(1, clients)
        assert result['failed'] == 3
        assert calls == [3]
    finally:
        await store.close()


async def test_delete_verification_timeout_preserves_metadata_and_does_not_read_again(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, config = await _xray(tmp_path, fake)
    try:
        await driver.add_client(1, {'id': PROTO, 'email': 'one@x'})
        calls = []
        async def unavailable(tag, email=None):
            calls.append(email)
            raise AgentError('UPSTREAM_TIMEOUT', 'verification timed out', 503)
        monkeypatch.setattr(fake, 'list_users', unavailable)
        with pytest.raises(AgentError) as error:
            await driver.delete_client(1, PROTO)
        assert error.value.code == 'DELETE_INCOMPLETE'
        assert calls == ['one@x']
        assert await store.get_doc('xray', 'client_quota', PROTO) is not None
    finally:
        await store.close()


async def test_vless_renewal_persists_quota_and_routing_without_editing_credentials(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, _ = await _xray(tmp_path, fake)
    try:
        user = {'id': PROTO, 'email': 'one@x', 'flow': 'xtls-rprx-vision'}
        await driver.add_client(1, user)

        async def edit_must_not_run(*_args, **_kwargs):
            raise AssertionError('renewal rewrote an unchanged native client')

        monkeypatch.setattr(fake, 'edit_users', edit_must_not_run)
        updated = await driver.update_client(1, PROTO, {
            'volume': 12345,
            'routing': {'outbound': {'tag': 'node-2'}},
        })
        assert updated['email'] == 'one@x'
        assert (await store.get_doc('xray', 'client_quota', PROTO))['volume'] == 12345
        assert fake.list_users('inbound-1', 'one@x')[0]['flow'] == 'xtls-rprx-vision'
        from agent.support.client_routing import ClientRoutingState

        route = ClientRoutingState(tmp_path).lookup('default', PROTO)
        assert route['routing']['outbound']['tag'] == 'node-2'
    finally:
        await store.close()


async def test_activation_does_not_wait_for_optional_lookup_before_add(tmp_path, monkeypatch):
    fake = FakeXrayHttpClient()
    store, driver, _ = await _xray(tmp_path, fake)
    try:
        user = {'id': PROTO, 'email': 'one@x'}
        await driver.add_client(1, user)
        await driver.update_client(1, PROTO, {'is_enabled': False})
        original = fake.list_users

        async def users(tag, email=None):
            rows = original(tag, email)
            if not rows:
                await asyncio.sleep(30)
            return rows

        monkeypatch.setattr(fake, 'list_users', users)
        result = await asyncio.wait_for(driver.update_client(1, PROTO, {**user, 'is_enabled': True}), 4)
        assert result['email'] == 'one@x'
        assert original('inbound-1', 'one@x')[0]['id'] == PROTO
    finally:
        await store.close()
