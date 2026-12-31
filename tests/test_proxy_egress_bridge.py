"""Standalone tests; no root, real network, sing-box binary or database required."""
from __future__ import annotations

import json
import socket
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from agent.support import proxy_egress as bridge


class Control:
    def __init__(self, response):
        self.response = bytearray(response)
        self.sent = []
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def sendall(self, value): self.sent.append(value)
    def recv(self, size):
        value = bytes(self.response[:size])
        del self.response[:size]
        return value
    def getpeername(self): return ('203.0.113.10', 1080)


class Datagram:
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def settimeout(self, value): pass
    def connect(self, address): self.address = address
    def send(self, value): self.query = value
    def recv(self, size):
        return self.query[:10] + self.query[10:12] + b'\x81\x80' + self.query[14:]


class ProxyBridgeTests(unittest.TestCase):
    def proxy(self, **changes):
        return bridge.validate({'tag': 'manual-a', 'type': 'socks5_udp', 'host': 'proxy.example', 'port': 1080, **changes})

    def test_identity_is_stable_valid_and_isolated_between_tokens(self):
        self.assertRegex(bridge.identity('a', 'exit'), r'^np[0-9a-f]{10}$')
        self.assertEqual(bridge.identity('a', 'exit'), bridge.identity('a', 'exit'))
        self.assertNotEqual(bridge.identity('a', 'exit'), bridge.identity('b', 'exit'))

    def test_only_udp_socks_is_accepted_and_credentials_fit_protocol(self):
        for change in [{'type': 'http'}, {'port': True}, {'port': 0}, {'host': 'host;cmd'}, {'tag': '../exit'}, {'username': 'a' * 256}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.proxy(**change)

    def test_config_has_no_auto_route_and_never_uses_direct_fallback(self):
        a, b = bridge.identity('a', 'exit'), bridge.identity('b', 'exit')
        config = bridge.build_config({a: self.proxy(username='user', password='secret'), b: self.proxy(host='second.example')})
        self.assertEqual(2, len(config['inbounds']))
        self.assertTrue(all(not row['auto_route'] for row in config['inbounds']))
        self.assertTrue(all(row['stack'] == 'mixed' for row in config['inbounds']))
        self.assertTrue(all(row['mtu'] == 1280 for row in config['inbounds']))
        self.assertEqual({'action': 'reject'}, config['route']['rules'][-1])
        self.assertTrue(all(row['type'] == 'socks' for row in config['outbounds']))
        self.assertEqual({a, b}, {row['outbound'] for row in config['route']['rules'][:-1]})
        self.assertNotEqual(config['inbounds'][0]['address'], config['inbounds'][1]['address'])

    def test_tun_setup_does_not_overwrite_a_conflicting_host_subnet(self):
        config = bridge.build_config({'np1234567890': self.proxy()})
        bridge.check_subnets(config, [{'dst': 'default', 'dev': 'eth0'}])
        bridge.check_subnets(config, [{'dst': '198.18.0.0/30', 'dev': 'np1234567890'}])
        with self.assertRaises(ValueError):
            bridge.check_subnets(config, [{'dst': '198.18.0.0/16', 'dev': 'wg0'}])

    def test_fail_closed_guard_is_independent_of_device_and_does_not_change_main(self):
        commands = bridge.guard_route_commands('np1234567890', 18000, '10.8.0.2/32', 25000)
        self.assertEqual(['route', 'replace', 'blackhole', 'default', 'metric', '32760', 'table', '18000'], commands[0])
        self.assertNotIn('dev', commands[0])
        self.assertNotIn('main', str(commands))
        self.assertIn('10.8.0.2/32', commands[1])
        self.assertEqual([], bridge.guard_route_commands('eth0', 18000, '10.8.0.2/32', 25000))
        with self.assertRaises(ValueError):
            bridge.guard_route_commands('np1234567890', 254, '10.8.0.2/32', 25000)

    def test_probe_verifies_udp_dns_not_just_tcp(self):
        control = Control(b'\x05\x00\x05\x00\x00\x01' + b'\x00' * 4 + b'\x04\x38')
        udp = Datagram()
        with patch.object(socket, 'create_connection', return_value=control), patch.object(socket, 'socket', return_value=udp), patch.object(socket, 'getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_DGRAM, 0, '', ('203.0.113.10', 1080))]):
            bridge.probe_udp(self.proxy())
        self.assertEqual('203.0.113.10', udp.address[0])
        self.assertEqual(b'\x05\x03', control.sent[1][:2])
        self.assertEqual(b'\x01\x01\x01\x01\x00\x35', udp.query[4:10])

    def test_proxy_without_udp_associate_is_rejected(self):
        control = Control(b'\x05\x00\x05\x07\x00\x01')
        with patch.object(socket, 'create_connection', return_value=control), self.assertRaisesRegex(ValueError, 'UDP ASSOCIATE'):
            bridge.probe_udp(self.proxy())

    def test_socks_authentication_failure_never_enables_a_bridge(self):
        control = Control(b'\x05\x02\x01\x01')
        with patch.object(socket, 'create_connection', return_value=control), self.assertRaisesRegex(ValueError, 'authentication failed'):
            bridge.probe_udp(self.proxy(username='user', password='bad'))
        self.assertEqual(b'\x01\x04user\x03bad', control.sent[1])

    def test_bad_dns_reply_is_rejected(self):
        control = Control(b'\x05\x00\x05\x00\x00\x01' + b'\x00' * 4 + b'\x04\x38')
        udp = Datagram()
        udp.recv = lambda size: b'\x00' * 20
        with patch.object(socket, 'create_connection', return_value=control), patch.object(socket, 'socket', return_value=udp), patch.object(socket, 'getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_DGRAM, 0, '', ('203.0.113.10', 1080))]), self.assertRaises(ValueError):
            bridge.probe_udp(self.proxy())

    def host(self, root, command=None):
        stack = ExitStack()
        self.addCleanup(stack.close)
        exists = Path.exists
        stack.enter_context(patch.object(Path, 'exists', lambda p: True if str(p) == '/dev/net/tun' or str(p).startswith('/sys/class/net/np') else exists(p)))
        stack.enter_context(patch.object(bridge.platform, 'system', return_value='Linux'))
        stack.enter_context(patch.object(bridge.os, 'geteuid', return_value=0))
        stack.enter_context(patch.object(bridge, 'UNIT_PATH', root / 'proxy.service'))
        stack.enter_context(patch.object(bridge, '_binary', return_value=root / 'sing-box'))
        probe = stack.enter_context(patch.object(bridge, 'probe_udp'))
        run = stack.enter_context(patch.object(bridge, '_run', side_effect=command, return_value='[]'))
        return probe, run

    def test_setup_is_private_idempotent_and_reuses_one_service_for_all_scopes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            probe, run = self.host(root)
            first = bridge.configure(root, 'a', self.proxy())
            probe.assert_called_once()
            self.assertTrue(first['ready'] and first['udp_verified'])
            self.assertEqual(0o600, (root / 'proxy-egress/nodes.json').stat().st_mode & 0o777)
            bridge.configure(root, 'a', self.proxy())
            probe.assert_called_once()
            bridge.configure(root, 'b', self.proxy())
            self.assertEqual(2, len(json.loads((root / 'proxy-egress/nodes.json').read_text())))
            self.assertIn('PartOf=agent.service', (root / 'proxy.service').read_text())
            self.assertFalse((root / 'proxy-egress/candidate.json').exists())

    def test_existing_bridge_receives_updated_tcp_stack_once_without_credential_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            probe, run = self.host(root)
            bridge.configure(root, 'a', self.proxy())
            live = root / 'proxy-egress/config.json'
            legacy = json.loads(live.read_text())
            for inbound in legacy['inbounds']:
                inbound['stack'] = 'gvisor'
            live.write_text(json.dumps(legacy))
            run.reset_mock()
            result = bridge.configure(root, 'a', self.proxy())
            self.assertTrue(result['changed'])
            self.assertEqual('mixed', json.loads(live.read_text())['inbounds'][0]['stack'])
            self.assertTrue(any('restart' in call.args[0] for call in run.call_args_list))
            run.reset_mock()
            self.assertFalse(bridge.configure(root, 'a', self.proxy())['changed'])
            self.assertFalse(any('restart' in call.args[0] for call in run.call_args_list))

    def test_failed_service_restart_restores_last_config_and_keeps_old_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.host(root)
            bridge.configure(root, 'a', self.proxy(password='old'))
            live = root / 'proxy-egress/config.json'
            previous = live.read_text()
            attempts = []
            def run(args):
                if 'restart' in args:
                    attempts.append(args)
                    if len(attempts) == 1: raise RuntimeError('restart failed')
            with patch.object(bridge, '_run', side_effect=run), self.assertRaises(RuntimeError):
                bridge.configure(root, 'a', self.proxy(password='new'))
            self.assertEqual(previous, live.read_text())
            self.assertEqual('old', next(iter(json.loads((root / 'proxy-egress/nodes.json').read_text()).values()))['password'])
            self.assertEqual(2, len(attempts))

    def test_delete_is_scoped_and_removes_last_config_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.host(root)
            bridge.configure(root, 'a', self.proxy())
            self.assertFalse(bridge.remove(root, 'b', 'manual-a')['removed'])
            self.assertTrue(bridge.remove(root, 'a', 'manual-a')['removed'])
            self.assertFalse((root / 'proxy-egress/config.json').exists())
            self.assertEqual({}, json.loads((root / 'proxy-egress/nodes.json').read_text()))


if __name__ == '__main__':
    unittest.main()
