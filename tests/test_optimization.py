from __future__ import annotations

import asyncio
import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from agent import optimization as opt
from agent.errors import AgentError


@pytest.mark.parametrize('value', [535, 65496, True, 1200.5, 'abc', '١٢٠٠', '1200;drop', None])
def test_invalid_mss(value):
    with pytest.raises(AgentError):
        opt.validate_mss(value)


@pytest.mark.parametrize('value', [536, 1360, '1460', 65495])
def test_valid_mss(value):
    assert opt.validate_mss(value) == int(value)


def test_rules_cover_paths_and_only_standard_quic_initial():
    rules = opt._rules({'quic_blocked': True, 'mss_enabled': True, 'mss': 1360})
    assert set(rules) == {'quic_input', 'quic_output', 'quic_forward', 'mss_input', 'mss_forward', 'mss_output', 'mss_postrouting'}
    for key, entries in rules.items():
        if key.startswith('quic'):
            assert len(entries) == 2
            assert '0xc0 @th,72,32 0x00000001' in entries[0]
            assert '0xd0 @th,72,32 0x6b3343cf' in entries[1]
            assert all('meta l4proto udp' in rule and 'dport' not in rule for rule in entries)
        else:
            assert 'tcp flags & (syn | rst) == syn' in entries[0]
            assert 'maxseg size set 1360' in entries[0]
    script = opt._script({'quic_blocked': False, 'mss_enabled': False, 'mss': None})
    assert script == f'add table inet {opt.TABLE}\ndelete table inet {opt.TABLE}\n'


@pytest.fixture
def fake_host(monkeypatch):
    monkeypatch.setattr(opt, '_require_host', lambda: None)
    monkeypatch.setattr(opt.sys, 'platform', 'linux')
    monkeypatch.setattr(opt.shutil, 'which', lambda _: '/usr/sbin/nft')
    # Windows lacks fcntl; use a stub only for mocked host tests.
    if os.name == 'nt':
        monkeypatch.setitem(sys.modules, 'fcntl', SimpleNamespace(flock=lambda *args: None, LOCK_EX=1, LOCK_NB=2))


async def test_enable_update_disable_and_persistence(tmp_path, monkeypatch, fake_host):
    applied = []

    async def apply(state):
        applied.append(dict(state))

    monkeypatch.setattr(opt, '_apply', apply)
    monkeypatch.setattr(opt, 'optimization_status', AsyncMock(return_value={}))
    await opt.configure(tmp_path, quic_blocked=True)
    await opt.configure(tmp_path, mss_enabled=True, mss='1360')
    assert opt._read(tmp_path) == {'quic_blocked': True, 'mss_enabled': True, 'mss': 1360}
    await opt.configure(tmp_path, mss=1400)
    await opt.configure(tmp_path, mss_enabled=False)
    assert applied[-1]['quic_blocked'] and not applied[-1]['mss_enabled']
    assert all(not chain.startswith('mss') for chain in opt._rules(applied[-1]))
    await opt.configure(tmp_path, quic_blocked=False)
    assert not opt._rules(opt._read(tmp_path))


async def test_failed_apply_does_not_save_and_failed_save_rolls_back(tmp_path, monkeypatch, fake_host):
    apply = AsyncMock(side_effect=AgentError('UNSUPPORTED_CAPABILITY', 'unsupported'))
    monkeypatch.setattr(opt, '_apply', apply)
    with pytest.raises(AgentError):
        await opt.configure(tmp_path, quic_blocked=True)
    assert not opt._path(tmp_path).exists()
    apply.side_effect = None
    monkeypatch.setattr(opt, '_save', lambda *args: (_ for _ in ()).throw(OSError('disk full')))
    with pytest.raises(OSError):
        await opt.configure(tmp_path, quic_blocked=True)
    assert apply.call_args.args[0]['quic_blocked'] is False


async def test_missing_rules_report_drift_and_worker_restores(tmp_path, monkeypatch, fake_host):
    opt._save(tmp_path, {'quic_blocked': True, 'mss_enabled': True, 'mss': None})
    monkeypatch.setattr(opt, 'run', AsyncMock(return_value=SimpleNamespace(returncode=0, stdout='{"nftables": []}', stderr='')))
    status = await opt.optimization_status(tmp_path)
    assert not status['quic_blocked'] and not status['mss_enabled'] and not status['in_sync']
    stop = asyncio.Event()

    async def configure(*args):
        stop.set()

    repair = AsyncMock(side_effect=configure)
    monkeypatch.setattr(opt, 'configure', repair)
    await opt.optimization_reconcile_loop(SimpleNamespace(data_dir=tmp_path), stop)
    repair.assert_awaited_once_with(tmp_path)


async def test_kernel_check_precedes_apply(monkeypatch, fake_host):
    run = AsyncMock(return_value=SimpleNamespace(returncode=1, stderr='unsupported expression'))
    monkeypatch.setattr(opt, 'run', run)
    with pytest.raises(AgentError, match='unsupported expression'):
        await opt._apply({'quic_blocked': True, 'mss_enabled': False, 'mss': None})
    assert run.await_count == 1
    assert run.call_args.args[0] == ['nft', '--check', '-f', '-']


async def test_live_rules_status_and_drift(tmp_path, monkeypatch, fake_host):
    state = {'quic_blocked': True, 'mss_enabled': True, 'mss': 1360}
    opt._save(tmp_path, state)
    rows = [{'rule': {'comment': f'{opt._signature(state)}:{chain}:{i}'}}
            for chain, rules in opt._rules(state).items() for i in range(len(rules))]

    async def run(args, **kwargs):
        payload = [{'table': {'family': 'inet', 'name': opt.TABLE}}] if args[-1] == 'tables' else rows
        return SimpleNamespace(returncode=0, stdout=json.dumps({'nftables': payload}), stderr='')

    monkeypatch.setattr(opt, 'run', run)
    assert (await opt.optimization_status(tmp_path))['in_sync']
    rows.pop()
    assert not (await opt.optimization_status(tmp_path))['in_sync']


@pytest.mark.skipif(os.environ.get('AGENT_TEST_NETFILTER') != '1', reason='requires isolated Linux network namespace')
async def test_linux_nft_enable_update_restart_cleanup(tmp_path):
    # CI executes this file inside an isolated namespace, never on host firewall rules.
    await opt.run(['nft', 'add', 'table', 'inet', 'unrelated_test'], check=True)
    state = {'quic_blocked': True, 'mss_enabled': True, 'mss': None}
    for value in (None, 1360, 1400):
        state['mss'] = value
        await opt.configure(tmp_path, **state)
        status = await opt.optimization_status(tmp_path)
        assert status['in_sync'] and status['mss_enabled'] and status['quic_blocked']
        await opt.configure(tmp_path)  # reload saved state, as after a restart
    await opt.configure(tmp_path, quic_blocked=False, mss_enabled=False)
    result = await opt.optimization_status(tmp_path)
    assert result['in_sync'] and not result['quic_blocked'] and not result['mss_enabled']
    await opt.run(['nft', 'list', 'table', 'inet', 'unrelated_test'], check=True)


@pytest.mark.skipif(os.environ.get('AGENT_TEST_NETFILTER') != '1', reason='requires isolated Linux network namespace')
async def test_linux_quic_packets_and_unrelated_udp(tmp_path):
    import socket

    await opt.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
        with socket.socket(family, socket.SOCK_DGRAM) as receiver, socket.socket(family, socket.SOCK_DGRAM) as sender:
            receiver.bind((host, 0))
            receiver.settimeout(0.15)
            target = receiver.getsockname()
            initial_packets = [bytes.fromhex('c000000001'), bytes.fromhex('d06b3343cf')]
            other_packets = [b'ordinary UDP', bytes.fromhex('e000000001'), bytes.fromhex('c06b3343cf'), bytes.fromhex('c000000002')]
            await opt.configure(tmp_path, quic_blocked=True)
            for packet in initial_packets:
                try:
                    sender.sendto(packet + bytes(1200), target)
                except PermissionError:
                    pass  # Linux reports an OUTPUT drop directly to a local sender.
                with pytest.raises(socket.timeout):
                    receiver.recvfrom(2048)
            for packet in other_packets:
                sender.sendto(packet, target)
                assert receiver.recvfrom(2048)[0] == packet
            await opt.configure(tmp_path, quic_blocked=False)
            for packet in initial_packets:
                sender.sendto(packet, target)
                assert receiver.recvfrom(2048)[0] == packet


@pytest.mark.skipif(os.environ.get('AGENT_TEST_NETFILTER') != '1', reason='requires isolated Linux network namespace')
async def test_linux_tcp_mss_changes_and_disable(tmp_path):
    import socket
    import struct

    await opt.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    for enabled in (True, False):
        await opt.configure(tmp_path, mss_enabled=enabled, mss=1360)
        with socket.socket() as listener, socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as capture:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            port = listener.getsockname()[1]
            capture.settimeout(1)
            with socket.create_connection(('127.0.0.1', port)):
                while True:
                    packet = capture.recv(65535)
                    tcp = packet[(packet[0] & 15) * 4:]
                    if struct.unpack('!H', tcp[2:4])[0] == port and tcp[13] & 2:
                        break
                options = tcp[20:(tcp[12] >> 4) * 4]
                actual = None
                while options:
                    kind = options[0]
                    if kind == 0:
                        break
                    if kind == 1:
                        options = options[1:]
                        continue
                    length = options[1]
                    if kind == 2:
                        actual = struct.unpack('!H', options[2:4])[0]
                        break
                    options = options[length:]
                assert actual is not None, 'TCP SYN did not contain an MSS option'
                assert actual == 1360 if enabled else actual > 1360
