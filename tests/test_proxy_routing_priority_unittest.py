"""Routing safety regressions runnable without the optional database test stack."""
import tempfile
import unittest
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock

from agent.support.client_routing import ClientRoutingState, _desired, _ordered, _outbound_matches, apply


class RoutingPriorityTests(unittest.TestCase):
    def test_direct_dns_and_geoip_follow_client_but_blocks_and_explicit_exceptions_stay(self):
        dns = {'port': '53', 'outboundTag': 'host'}
        ip = {'ip': ['geoip:private'], 'outboundTag': 'direct'}
        block = {'domain': ['geosite:ads'], 'outboundTag': 'blocked'}
        exception = {'user': ['admin'], 'domain': ['example.org'], 'outboundTag': 'direct'}
        assigned = {'user': ['client'], 'outboundTag': 'proxy'}
        self.assertEqual(_ordered([dns, ip, block, exception, assigned], {'host'}),
                         [block, exception, assigned, dns, ip])

    def test_flat_endpoint_is_material_but_empty_native_defaults_are_not(self):
        wanted = {'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': 'new', 'port': 1080}]}}
        actual = deepcopy(wanted)
        actual['settings'].update(address='old', port=80)
        self.assertFalse(_outbound_matches(actual, wanted))
        actual['settings'].update(address='', port=0, user='', **{'pass': ''})
        self.assertTrue(_outbound_matches(actual, wanted))


class ReconcileTests(unittest.IsolatedAsyncioTestCase):
    async def test_pending_endpoint_edit_replaces_flat_shadow_and_route_in_one_write(self):
        with tempfile.TemporaryDirectory() as directory:
            state = ClientRoutingState(directory)
            outbound = {'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': 'new', 'port': 1080}]}}
            state.upsert('default', 'vless', {'id': 'c1', 'email': 'client', 'routing': {'outbound': outbound}})
            old = deepcopy(outbound)
            old['settings']['address'] = 'stale'
            legacy = {'tag': 'route-node:1', 'user': ['client', 'other'], 'outboundTag': 'proxy'}
            config = {'routing': {'rules': [legacy]}, 'outbounds': [old], 'inbounds': []}
            driver = SimpleNamespace(settings=SimpleNamespace(data_dir=directory),
                                     _invalidate_config_cache=lambda: None,
                                     _cached_config=AsyncMock(side_effect=lambda: deepcopy(config)),
                                     store=SimpleNamespace(resource_scope_map=AsyncMock(return_value={})),
                                     add_outbounds=AsyncMock(), _ensure_outbound_binds=AsyncMock())
            async def edit(rows):
                # Existing route must still be present while preparing the replacement.
                self.assertEqual(config['routing']['rules'], [legacy])
                config['outbounds'] = deepcopy(rows)
            async def replace(rules, extras):
                config['routing'] = {**extras, 'rules': deepcopy(rules)}
            driver.edit_outbounds = AsyncMock(side_effect=edit)
            driver.replace_rules = AsyncMock(side_effect=replace)
            self.assertTrue((await apply(driver))['ok'])
            driver.edit_outbounds.assert_awaited_once_with([outbound])
            driver.replace_rules.assert_awaited_once()
            self.assertTrue(any(rule.get('user') == ['other'] for rule in config['routing']['rules']))
            row = state.rows()[0]
            self.assertEqual(row['applied'], row['version'])
            self.assertTrue((await apply(driver))['ok'])
            driver.edit_outbounds.assert_awaited_once()

    async def test_applied_routes_get_priority_repaired_once_without_reverting_shared_outbound(self):
        with tempfile.TemporaryDirectory() as directory:
            state = ClientRoutingState(directory)
            state.upsert('default', 'vless', {'id': 'c1', 'email': 'client', 'routing': {'outbound': {
                'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': 'old', 'port': 1080}]},
            }}})
            row = state.rows()[0]
            state.complete(row)
            direct = {'domain': ['example.org'], 'outboundTag': 'host'}
            desired = _desired(row)
            live = {'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': 'new', 'port': 1080}]}}
            config = {'routing': {'domainStrategy': 'AsIs', 'rules': [direct, desired]},
                      'outbounds': [{'tag': 'host', 'protocol': 'freedom'}, live], 'inbounds': []}
            driver = SimpleNamespace(settings=SimpleNamespace(data_dir=directory),
                                     _invalidate_config_cache=lambda: None,
                                     _cached_config=AsyncMock(side_effect=lambda: deepcopy(config)),
                                     edit_outbounds=AsyncMock(), add_outbounds=AsyncMock())
            async def replace(rules, extras):
                config['routing'] = {**extras, 'rules': deepcopy(rules)}
            driver.replace_rules = AsyncMock(side_effect=replace)
            self.assertTrue((await apply(driver))['ok'])
            self.assertEqual(config['routing']['rules'], [desired, direct])
            self.assertEqual(config['routing']['domainStrategy'], 'AsIs')
            self.assertTrue((await apply(driver))['ok'])
            driver.replace_rules.assert_awaited_once()
            driver.edit_outbounds.assert_not_awaited()
            driver.add_outbounds.assert_not_awaited()
            self.assertEqual(config['outbounds'][1], live)


if __name__ == '__main__':
    unittest.main()
