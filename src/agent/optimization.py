"""Host-wide TCP tuning and selective QUIC filtering, reconciled by agent work."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from agent.errors import AgentError
from agent.logutil import get_logger
from agent.support.process import run

TABLE = 'netinja_optimization'
log = get_logger('optimization')


def validate_mss(value: Any) -> int:
    text = str(value).strip()
    if not text.isascii() or not text.isdecimal() or not 536 <= int(text) <= 65495:
        raise AgentError('VALIDATION_ERROR', 'TCP MSS must be an integer between 536 and 65495')
    return int(text)


def _path(data_dir: str | Path) -> Path:
    return Path(data_dir) / 'optimization' / 'state.json'


def _read(data_dir: str | Path) -> dict[str, Any]:
    path = _path(data_dir)
    if not path.is_file():
        return {'quic_blocked': False, 'mss_enabled': False, 'mss': None}
    try:
        state = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(state, dict) or any(type(state.get(k)) is not bool for k in ('quic_blocked', 'mss_enabled')):
            raise ValueError('invalid optimization state')
        if state.get('mss') is not None:
            state['mss'] = validate_mss(state['mss'])
        return state
    except (ValueError, TypeError) as exc:
        raise AgentError('VALIDATION_ERROR', f'Cannot read optimization state: {exc}') from exc


def _save(data_dir: str | Path, state: dict[str, Any]) -> None:
    path = _path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(state, indent=2) + '\n', encoding='utf-8')
    temporary.replace(path)


def _require_host() -> None:
    if not sys.platform.startswith('linux') or not shutil.which('nft'):
        raise AgentError('UNSUPPORTED_CAPABILITY', 'Optimization firewall controls require Linux and nftables')
    if getattr(os, 'geteuid', lambda: -1)() != 0:
        raise AgentError('VALIDATION_ERROR', 'Optimization firewall controls require root')


def _rules(state: dict[str, Any]) -> dict[str, list[str]]:
    chains: dict[str, list[str]] = {}
    if state['quic_blocked']:
        # UDP-relative offsets: 8-byte UDP header, then long-header byte and version.
        # v1 Initial has type bits 00; v2 Initial has type bits 01 (RFC 9369).
        for hook in ('input', 'forward', 'output'):
            chains[f'quic_{hook}'] = [
                f'meta l4proto udp @th,64,8 & 0xf0 == {flags} @th,72,32 {version} counter drop'
                for flags, version in (('0xc0', '0x00000001'), ('0xd0', '0x6b3343cf'))
            ]
    if state['mss_enabled']:
        value = state['mss']
        # Never increase an advertised MSS. Run after the core-specific mangle rules.
        hooks = ('input', 'forward', 'output', 'postrouting') if value else ('forward', 'postrouting')
        for hook in hooks:
            ceiling = str(value) if value else 'rt mtu'
            chains[f'mss_{hook}'] = [
                'meta l4proto tcp tcp flags & (syn | rst) == syn '
                f'tcp option maxseg size set {ceiling} counter'
            ]
    return chains


def _signature(state: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(_rules(state), sort_keys=True).encode()).hexdigest()[:16]


def _script(state: dict[str, Any]) -> str:
    # One nft transaction replaces only our table; unrelated rules are untouched.
    lines = [f'add table inet {TABLE}', f'delete table inet {TABLE}']
    rules = _rules(state)
    if not rules:
        return '\n'.join(lines) + '\n'
    lines.append(f'table inet {TABLE} {{')
    signature = _signature(state)
    for chain, entries in rules.items():
        kind, hook = chain.split('_', 1)
        priority = -10 if kind == 'quic' else -149
        lines.extend([f'chain {chain} {{', f'type filter hook {hook} priority {priority}; policy accept;'])
        for index, rule in enumerate(entries):
            lines.append(f'{rule} comment "{signature}:{chain}:{index}"')
        lines.append('}')
    lines.append('}')
    return '\n'.join(lines) + '\n'


async def _apply(state: dict[str, Any]) -> None:
    _require_host()
    script = _script(state)
    for args in (['nft', '--check', '-f', '-'], ['nft', '-f', '-']):
        result = await run(args, input_text=script, timeout=15)
        if result.returncode:
            raise AgentError('UNSUPPORTED_CAPABILITY', f'Cannot apply optimization rules: {result.stderr.strip()[:400]}')


async def configure(
    data_dir: str | Path, *, quic_blocked: bool | None = None,
    mss_enabled: bool | None = None, mss: Any = ...,
) -> dict[str, Any]:
    _require_host()
    # Shared with the worker and other menus; no concurrent stale state updates.
    import fcntl

    path = _path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix('.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise AgentError('VALIDATION_ERROR', 'Optimization is being updated; retry shortly') from exc
        previous = _read(data_dir)
        state = dict(previous)
        if quic_blocked is not None:
            state['quic_blocked'] = bool(quic_blocked)
        if mss_enabled is not None:
            state['mss_enabled'] = bool(mss_enabled)
        if mss is not ...:
            state['mss'] = None if mss is None else validate_mss(mss)
        await _apply(state)
        try:
            _save(data_dir, state)
        except OSError:
            await _apply(previous)
            raise
    return await optimization_status(data_dir)


async def optimization_status(data_dir: str | Path) -> dict[str, Any]:
    state = _read(data_dir)
    supported = sys.platform.startswith('linux') and bool(shutil.which('nft'))
    result: dict[str, Any] = {'supported': supported, 'configured': state, 'quic_blocked': False,
                              'mss_enabled': False, 'mss': state['mss'], 'in_sync': not any(_rules(state))}
    if not supported:
        return result
    proc = await run(['nft', '-j', 'list', 'tables'], timeout=10)
    if proc.returncode:
        result.update(in_sync=False, error=proc.stderr.strip())
        return result
    tables = json.loads(proc.stdout).get('nftables', [])
    exists = any(row.get('table', {}).get('family') == 'inet' and row['table'].get('name') == TABLE for row in tables)
    if not exists:
        return result
    proc = await run(['nft', '-j', 'list', 'table', 'inet', TABLE], timeout=10)
    if proc.returncode:
        result.update(in_sync=False, error=proc.stderr.strip())
        return result
    rows = json.loads(proc.stdout).get('nftables', [])
    comments = {row['rule'].get('comment') for row in rows if 'rule' in row}
    signature = _signature(state)
    expected = {f'{signature}:{chain}:{index}' for chain, entries in _rules(state).items() for index in range(len(entries))}
    result['in_sync'] = comments == expected
    for kind, key in (('quic', 'quic_blocked'), ('mss', 'mss_enabled')):
        actual = {tag for tag in comments if tag and f':{kind}_' in tag}
        wanted = {tag for tag in expected if f':{kind}_' in tag}
        result[key] = bool(actual) and (not wanted or actual == wanted)
    return result


async def reconcile_optimization(data_dir: str | Path) -> None:
    from agent.bbr import BBR_SYSCTL_PATH, _apply_sysctl, _persisted_settings, _read_sysctl

    if sys.platform.startswith('linux') and BBR_SYSCTL_PATH.is_file():
        desired = _persisted_settings()
        if desired and any([await _read_sysctl(key) != value for key, value in desired.items()]):
            await _apply_sysctl(desired)
    if _path(data_dir).is_file():
        status = await optimization_status(data_dir)
        if not status['in_sync']:
            await configure(data_dir)


async def optimization_reconcile_loop(settings: Any, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await reconcile_optimization(settings.data_dir)
        except Exception:
            log.exception('optimization reconciliation failed')
        try:
            await asyncio.wait_for(stop.wait(), timeout=30)
        except asyncio.TimeoutError:
            pass
