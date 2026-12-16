from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from agent import bbr
from agent.errors import AgentError


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr(bbr, 'BBR_MODULE_PATH', tmp_path / 'modules' / 'bbr.conf')
    monkeypatch.setattr(bbr, 'BBR_SYSCTL_PATH', tmp_path / 'sysctl' / 'bbr.conf')
    monkeypatch.setattr(bbr, '_require_linux', lambda: None)
    monkeypatch.setattr(bbr, '_require_root', lambda: None)
    monkeypatch.setattr(bbr, '_module_loaded', lambda: False)
    values = {'net.ipv4.tcp_congestion_control': 'reno', 'net.core.default_qdisc': 'fq_codel',
              'net.ipv4.tcp_available_congestion_control': 'reno cubic bbr'}

    async def execute(args, **kwargs):
        if args[:2] == ['sysctl', '-n']:
            return SimpleNamespace(returncode=0, stdout=values.get(args[-1], ''), stderr='')
        if args[:2] == ['sysctl', '-w']:
            key, value = args[-1].split('=', 1)
            values[key] = value
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(bbr, '_run', execute)
    return values


async def test_status_and_builtin_kernel_do_not_need_modprobe(host, monkeypatch):
    loader = AsyncMock(side_effect=AssertionError('built-in BBR needs no modprobe'))
    monkeypatch.setattr(bbr, '_load_module', loader)
    result = await bbr.bbr_status()
    assert result['supported'] and not result['enabled']
    await bbr.bbr_enable()
    assert (await bbr.bbr_status())['enabled']
    loader.assert_not_called()


async def test_enable_repeat_install_and_disable_restore_original(host):
    await bbr.bbr_enable()
    saved = bbr.BBR_SYSCTL_PATH.read_text()
    await bbr.bbr_enable()
    assert bbr.BBR_SYSCTL_PATH.read_text() == saved
    await bbr.bbr_install(apply=False)
    result = await bbr.bbr_disable(remove_persistence=True)
    assert result['enabled'] is False
    assert host['net.ipv4.tcp_congestion_control'] == 'reno'
    assert host['net.core.default_qdisc'] == 'fq_codel'
    assert not bbr.BBR_SYSCTL_PATH.exists()
    assert not bbr.BBR_MODULE_PATH.exists()
    await bbr.bbr_disable()
    assert host['net.ipv4.tcp_congestion_control'] == 'reno'


async def test_install_without_apply_saves_original_for_reboot(host):
    await bbr.bbr_install(apply=False)
    assert host['net.ipv4.tcp_congestion_control'] == 'reno'
    assert bbr._previous_settings()['net.ipv4.tcp_congestion_control'] == 'reno'
    host.update(bbr.BBR_SETTINGS)  # sysctl.d applies at reboot
    await bbr.bbr_disable()
    assert host['net.ipv4.tcp_congestion_control'] == 'reno'


async def test_unsupported_kernel_leaves_no_persistence(host, monkeypatch):
    host['net.ipv4.tcp_available_congestion_control'] = 'reno cubic'
    monkeypatch.setattr(bbr, '_load_module', AsyncMock(return_value={'loaded': False}))
    with pytest.raises(AgentError, match='Kernel does not expose BBR'):
        await bbr.bbr_enable()
    assert not bbr.BBR_SYSCTL_PATH.exists()


async def test_apply_failure_rolls_back_runtime_and_files(host, monkeypatch):
    original = bbr._run
    failed = False

    async def execute(args, **kwargs):
        nonlocal failed
        if args[-1] == 'net.ipv4.tcp_congestion_control=bbr' and not failed:
            failed = True
            return SimpleNamespace(returncode=1, stdout='', stderr='denied')
        return await original(args, **kwargs)

    monkeypatch.setattr(bbr, '_run', execute)
    with pytest.raises(AgentError, match='denied'):
        await bbr.bbr_enable()
    assert host['net.core.default_qdisc'] == 'fq_codel'
    assert not bbr.BBR_SYSCTL_PATH.exists()


async def test_requires_root(monkeypatch):
    monkeypatch.setattr(bbr, '_require_linux', lambda: None)
    monkeypatch.setattr(bbr.os, 'geteuid', lambda: 1000, raising=False)
    with pytest.raises(AgentError, match='root'):
        await bbr.bbr_install()


async def test_disable_preserves_restored_baseline_for_reboot(host):
    await bbr.bbr_enable()
    await bbr.bbr_disable()
    assert bbr._persisted_settings()['net.ipv4.tcp_congestion_control'] == 'reno'
    await bbr.bbr_disable()
    await bbr.bbr_enable()
    await bbr.bbr_disable()
    assert host['net.core.default_qdisc'] == 'fq_codel'
    await bbr.bbr_disable(remove_persistence=True)
    assert not bbr.BBR_SYSCTL_PATH.exists()
