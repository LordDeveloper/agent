"""Durable client-owned Xray routing. Requests save intent; agent work applies it.

One atomic file per client avoids a full-store JSON rewrite and SQLite writer
contention on CRUD. Names are hashes; payloads are never used as filesystem paths.
"""
from __future__ import annotations

import asyncio
import fcntl
import hashlib
import json
import os
import uuid
import time
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from typing import Any

from agent.auth_scope import current_scope
from agent.errors import AgentError


def _hash(scope: str, key: str) -> str:
    return hashlib.sha256(f'{scope}:{key}'.encode()).hexdigest()


def validate(value: Any) -> None:
    if value is None:
        return
    if not isinstance(value, dict):
        raise AgentError('VALIDATION_ERROR', 'routing must be an object or null', 422)
    outbound = value.get('outbound')
    if outbound is not None:
        if not isinstance(outbound, dict) or not isinstance(outbound.get('tag'), str) or not outbound['tag'].strip():
            raise AgentError('VALIDATION_ERROR', 'routing.outbound.tag is required', 422)
        if str(outbound['tag']).lower() in {'direct', 'blocked', 'block', 'blackhole', 'api'}:
            raise AgentError('VALIDATION_ERROR', 'client routing requires a dedicated outbound tag', 422)
    domains = value.get('ads_domains', [])
    if not isinstance(domains, list) or len(domains) > 256 or any(not isinstance(item, str) for item in domains):
        raise AgentError('VALIDATION_ERROR', 'routing.ads_domains must be a short string list', 422)
    tags = value.get('legacy_tags', [])
    if not isinstance(tags, list) or len(tags) > 10 or any(not isinstance(tag, str) for tag in tags):
        raise AgentError('VALIDATION_ERROR', 'routing.legacy_tags must be a short string list', 422)


class ClientRoutingState:
    def __init__(self, data_dir: str | Path):
        self.root = Path(data_dir) / 'client-routing' / 'xray'

    @contextmanager
    def lock(self, name: str):
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        with (self.root / (name + '.lock')).open('a') as handle:
            os.chmod(handle.name, 0o600)
            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)

    def read(self, key: str) -> dict:
        path = self.root / (key + '.json')
        try:
            data = json.loads(path.read_text())
        except FileNotFoundError:
            return {}
        # Do not silently lose a corrupt desired state.
        if not isinstance(data, dict):
            raise ValueError('client routing state must be an object')
        return data

    def write(self, key: str, row: dict, *, sync_directory: bool = True) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = self.root / (key + '.' + uuid.uuid4().hex + '.tmp')
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, 'w') as handle:
                json.dump(row, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.root / (key + '.json'))
            if sync_directory:
                self._sync_directory()
        finally:
            temporary.unlink(missing_ok=True)

    def _sync_directory(self) -> None:
        directory = os.open(self.root, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def upsert(self, scope: str, inbound: str, client: dict) -> bool:
        cid = str(client.get('node_id') or client.get('id') or client.get('email') or '')
        email = str(client.get('email') or '')
        if not cid or not email:
            raise AgentError('VALIDATION_ERROR', 'routed client needs identity and email', 422)
        key = _hash(scope, cid)
        with self.lock(key):
            old = self.read(key)
            routing = deepcopy(client.get('routing'))
            if isinstance(routing, dict) and isinstance(old.get('routing'), dict):
                for name in ('outbound', 'ads_domains'):
                    if name not in routing and name in old['routing']:
                        routing[name] = deepcopy(old['routing'][name])
            emails = sorted(set(old.get('emails', [])) | {email})
            aliases = sorted(set(old.get('aliases', [])) | {cid, email, str(client.get('id') or ''), str(client.get('client_link_uuid') or '')} - {''})
            if old and not old.get('deleted') and old.get('routing') == routing and old.get('inbound') == inbound and old.get('email') == email:
                if aliases != old.get('aliases'):
                    old['aliases'] = aliases
                    self.write(key, old)
                self._ensure_aliases(scope, key, aliases)
                return old.get('applied') != old['version']
            row = {'key': key, 'scope': scope, 'client_id': cid, 'inbound': inbound, 'aliases': aliases,
                   'email': email, 'emails': emails, 'routing': routing,
                   'deleted': False, 'version': uuid.uuid4().hex}
            self.write(key, row)
            self._ensure_aliases(scope, key, aliases)
        return True

    def _ensure_aliases(self, scope: str, key: str, aliases: list[str]) -> None:
        changed = False
        try:
            for alias in aliases:
                alias_key = 'alias-' + _hash(scope, alias)
                if self.read(alias_key).get('key') != key:
                    self.write(alias_key, {'key': key}, sync_directory=False)
                    changed = True
        finally:
            if changed:
                self._sync_directory()

    def lookup(self, scope: str, alias: str) -> dict:
        index = self.read('alias-' + _hash(scope, alias))
        row = self.read(index.get('key') or _hash(scope, alias))
        return row if row.get('scope') == scope else {}

    def remove(self, scope: str, keys: list[str], inbound: str, fallback: dict | None = None) -> None:
        targets = {row['key']: row for alias in keys if (row := self.lookup(scope, alias))}
        if not targets and fallback and keys:
            key = _hash(scope, keys[0])
            targets[key] = {'key': key, 'scope': scope, 'client_id': keys[0], 'inbound': inbound,
                            'email': fallback['email'], 'emails': [fallback['email']],
                            'routing': fallback.get('routing')}
        for key, snapshot in targets.items():
            with self.lock(key):
                row = self.read(key) or snapshot
                # An old inbound deletion cannot remove a newer protocol move.
                if row.get('scope') != scope or row.get('inbound') != inbound:
                    continue
                row.update(deleted=True, version=uuid.uuid4().hex)
                self.write(key, row)

    def rows(self) -> list[dict]:
        if not self.root.exists():
            return []
        return [row for path in self.root.glob('*.json') if not path.stem.startswith('alias-') and (row := self.read(path.stem))]

    def complete(self, row: dict) -> None:
        with self.lock(row['key']):
            latest = self.read(row['key'])
            if latest.get('version') == row['version']:
                if latest.get('deleted'):
                    for alias in latest.get('aliases', []):
                        alias_key = 'alias-' + _hash(latest['scope'], alias)
                        if self.read(alias_key).get('key') == row['key']:
                            (self.root / (alias_key + '.json')).unlink(missing_ok=True)
                    (self.root / (row['key'] + '.json')).unlink(missing_ok=True)
                else:
                    latest['applied'] = row['version']
                    self.write(row['key'], latest)

    def complete_many(self, rows: list[dict]) -> None:
        for row in rows:
            self.complete(row)


def _signal(state: ClientRoutingState) -> None:
    state.root.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    (state.root.parent / 'xray.wake').touch(mode=0o600)


def _marker(state: ClientRoutingState) -> int:
    try:
        return (state.root.parent / 'xray.wake').stat().st_mtime_ns
    except FileNotFoundError:
        return 0


async def save_clients(driver, inbound: str, clients: list[dict]) -> str:
    routed = [row for row in clients if 'routing' in row]
    if not routed:
        return 'not_required'
    state = ClientRoutingState(driver.settings.data_dir)
    scope = current_scope()
    pending = await asyncio.to_thread(lambda: [state.upsert(scope, inbound, row) for row in routed])
    if any(pending):
        await asyncio.to_thread(_signal, state)
        return 'pending'
    return 'completed'


async def remove_clients(driver, inbound: str, keys: list[str], *, email: str = "", routing: dict | None = None) -> None:
    state = ClientRoutingState(driver.settings.data_dir)
    scope = current_scope()
    await asyncio.to_thread(state.remove, scope, keys, inbound, {"email": email, "routing": routing} if email else None)
    await asyncio.to_thread(_signal, state)


def _tag(row: dict) -> str:
    return 'agent-client:' + row['key']


def _outbound(row: dict) -> dict | None:
    outbound = deepcopy((row.get('routing') or {}).get('outbound'))
    if outbound and outbound.get('protocol') and row.get('scope') != 'default':
        outbound['tag'] = 'agent-outbound:' + _hash(row['scope'], outbound['tag'])
    return outbound


def _desired(row: dict) -> dict | None:
    outbound = _outbound(row)
    if row.get('deleted') or not outbound:
        return None
    return {'type': 'field', 'tag': _tag(row), 'user': [row['email']],
            'inboundTag': [row['inbound']], 'outboundTag': outbound['tag']}


def _ads_rule(row: dict) -> dict | None:
    domains = (row.get('routing') or {}).get('ads_domains')
    if row.get('deleted') or not domains:
        return None
    return {'type': 'field', 'tag': _tag(row) + ':ads', 'user': [row['email']],
            'inboundTag': [row['inbound']], 'domain': domains,
            'outboundTag': 'agent-block:' + _hash(row['scope'], 'ads')}


def _contains(actual: Any, wanted: Any) -> bool:
    if isinstance(wanted, dict):
        return isinstance(actual, dict) and all(key in actual and _contains(actual[key], value) for key, value in wanted.items())
    return actual == wanted


def _outbound_matches(actual: dict | None, wanted: dict) -> bool:
    if not isinstance(actual, dict):
        return False
    # A legacy flat proxy address overrides settings.servers in Xray. Treat it
    # as a material difference, not as a harmless extra key in the live object.
    if str(wanted.get('protocol') or '').lower() in {'http', 'socks'}:
        expected = wanted.get('settings') or {}
        live = actual.get('settings') or {}
        if isinstance(expected, dict) and isinstance(live, dict) and expected.get('servers'):
            if live.get('address'):
                return False
    return _contains(actual, wanted)


def _matches(rule: dict | None, desired: dict | None) -> bool:
    if desired is None:
        return rule is None
    if not rule:
        return False
    return all(rule.get(key) == desired.get(key) for key in ('user', 'inboundTag', 'outboundTag', 'domain'))


def _ordered(rules: list[dict], direct_tags: set[str] | None = None) -> list[dict]:
    direct_tags = {'direct', 'freedom'} | {str(tag).lower() for tag in (direct_tags or ())}
    specific, steering, fallback = [], [], []
    for rule in rules:
        constrained = any(rule.get(key) for key in ('domain', 'ip', 'port', 'source', 'sourceIP', 'protocol', 'attrs'))
        if not rule.get('user') and str(rule.get('outboundTag') or '').lower() in direct_tags:
            fallback.append(rule)
        elif constrained or str(rule.get('tag') or rule.get('ruleTag')) == 'ads-block':
            specific.append(rule)
        elif rule.get('user'):
            steering.append(rule)
        else:
            fallback.append(rule)
    return specific + steering + fallback


async def apply(driver) -> dict:
    state = ClientRoutingState(driver.settings.data_dir)
    if not state.root.exists():
        return {'ok': True}
    # Separate API and work processes can both be configured to run maintenance.
    # Never hold a desired-state file lock while awaiting Xray/kernel I/O.
    lock = (state.root / 'apply.lock').open('a')
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {'ok': False, 'reason': 'client routing is already running'}
        rows = await asyncio.to_thread(state.rows)
        if not rows:
            return {'ok': True}
        driver._invalidate_config_cache()
        config = await driver._cached_config()
        rules = deepcopy((config.get('routing') or {}).get('rules') or [])
        outbounds = {row.get('tag'): row for row in config.get('outbounds', []) if isinstance(row, dict)}
        direct_tags = {tag for tag, outbound in outbounds.items() if str(outbound.get('protocol') or '').lower() == 'freedom'}
        present = {str(rule.get('tag') or rule.get('ruleTag') or ''): rule for rule in rules if isinstance(rule, dict)}
        pending = [row for row in rows if row.get('applied') != row.get('version')
                   or not _matches(present.get(_tag(row)), _desired(row))
                   or not _matches(present.get(_tag(row) + ':ads'), _ads_rule(row))]
        if not pending:
            # Upgrade an already-applied intent too; presence alone does not
            # prove that a preceding public-IP/GeoIP direct rule cannot bypass it.
            ordered = _ordered(rules, direct_tags)
            if ordered != rules:
                extras = {key: value for key, value in (config.get('routing') or {}).items() if key != 'rules'}
                await driver.replace_rules(ordered, extras)
                driver._invalidate_config_cache()
            return {'ok': True}
        # Resolve all outbound intents first, then write each group once.
        wanted_outbounds = {}
        for row in pending:
            outbound = _outbound(row)
            if not row.get('deleted') and outbound and outbound.get('protocol'):
                wanted_outbounds[outbound['tag']] = outbound
            ads = _ads_rule(row)
            if ads and ads['outboundTag'] not in outbounds:
                wanted_outbounds[ads['outboundTag']] = {
                    'tag': ads['outboundTag'], 'protocol': 'blackhole', 'settings': {},
                }

        for row in pending:
            outbound = _outbound(row)
            if row.get('deleted') or not outbound or outbound.get('protocol'):
                continue
            tag = outbound['tag']
            if tag not in wanted_outbounds:
                if tag not in outbounds:
                    raise AgentError('CONFIG_NOT_FOUND', f"Outbound [{tag}] not found", 404)
                wanted_outbounds[tag] = outbounds[tag]

        new_outbounds = []
        edited_outbounds = []
        unchanged_outbounds = []
        for tag, outbound in wanted_outbounds.items():
            existing = outbounds.get(tag)
            if existing is None:
                new_outbounds.append(outbound)
            elif _outbound_matches(existing, outbound):
                unchanged_outbounds.append(outbound)
            else:
                edited_outbounds.append(outbound)

        if new_outbounds:
            await driver.add_outbounds(new_outbounds)
        if edited_outbounds:
            await driver.edit_outbounds(edited_outbounds)
        if unchanged_outbounds:
            await driver._ensure_outbound_binds(unchanged_outbounds)

        owned_tags = {tag for row in pending for tag in (_tag(row), _tag(row) + ':ads')}
        emails = {email for row in pending for email in row.get('emails', [])}
        # Legacy global user groups have no tenant/inbound annotation. Leave an
        # ambiguous email alone when another scope still has that credential.
        scopes = await driver.store.resource_scope_map('xray', 'inbound')
        owners = {}
        from agent.support import xray_client_rows
        for inbound in config.get('inbounds') or []:
            if not isinstance(inbound, dict):
                continue
            owner = scopes.get(str(inbound.get('tag') or ''), 'default')
            for client in xray_client_rows(inbound):
                owners.setdefault(str(client.get('email') or ''), set()).add(owner)
        wanted_owners = {}
        for row in pending:
            for email in row.get('emails', []):
                wanted_owners.setdefault(email, set()).add(row['scope'])
        emails = {email for email in emails if not (owners.get(email, set()) - wanted_owners[email])}
        deleted_anchors = {(row['scope'], row['inbound'], row['email']) for row in pending if row.get('deleted')}
        next_rules = []
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            tag = str(rule.get('tag') or rule.get('ruleTag') or '')
            if tag in owned_tags:
                continue
            users, inbounds = rule.get('user'), rule.get('inboundTag')
            if tag.startswith('agent-client:') and isinstance(users, list) and len(users) == 1 and isinstance(inbounds, list) and len(inbounds) == 1:
                anchor = (scopes.get(str(inbounds[0]), 'default'), str(inbounds[0]), str(users[0]))
                if anchor in deleted_anchors:
                    # Native snapshots may outlive the local intent index.
                    continue
            legacy = tag == 'ads-block' or tag.startswith(('route-node:', 'node:', 'sub-', 'region-user-'))
            users = rule.get('user')
            if legacy and isinstance(users, list):
                remaining = [user for user in users if user not in emails]
                if remaining != users:
                    if not remaining:
                        continue
                    rule['user'] = remaining
            next_rules.append(rule)
        next_rules = [rule for row in pending for rule in (_ads_rule(row), _desired(row)) if rule is not None] + next_rules
        # One atomic replace preserves all other clients even if a write fails.
        # Never remove a shared grouped rule and then try to add its survivors.
        extras = {key: value for key, value in (config.get('routing') or {}).items() if key != 'rules'}
        if next_rules != rules:
            await driver.replace_rules(_ordered(next_rules, direct_tags), extras)
        driver._invalidate_config_cache()
        saved = await driver._cached_config()
        saved_rules = (saved.get('routing') or {}).get('rules') or []
        by_tag = {str(rule.get('tag') or rule.get('ruleTag') or ''): rule for rule in saved_rules if isinstance(rule, dict)}
        for row in pending:
            desired = _desired(row)
            if desired is None:
                if _tag(row) in by_tag:
                    raise AgentError('ROUTING_INCOMPLETE', 'deleted client route is still persisted', 503)
            elif not _matches(by_tag.get(_tag(row)), desired):
                raise AgentError('ROUTING_INCOMPLETE', 'client route was not persisted', 503)
            if not _matches(by_tag.get(_tag(row) + ':ads'), _ads_rule(row)):
                raise AgentError('ROUTING_INCOMPLETE', 'ads policy was not persisted', 503)
        await asyncio.to_thread(state.complete_many, pending)
        return {'ok': True}
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


async def reconcile_loop(registry, settings, stop: asyncio.Event) -> None:
    """Independent worker loop: no global task-book rewrite or idle HTTP polling."""
    from agent.logutil import get_logger
    log = get_logger('client-routing')
    if 'xray' not in settings.cores():
        return
    driver = registry.get('xray')
    state = ClientRoutingState(settings.data_dir)
    seen = -1
    last_check = 0.0
    next_retry = 0.0
    failures = 0
    while not stop.is_set():
        marker = await asyncio.to_thread(_marker, state)
        now = time.monotonic()
        if now >= next_retry and (marker != seen or now - last_check >= 60):
            # Batch a burst of simultaneous client mutations off the request path.
            await asyncio.sleep(0.1)
            try:
                result = await asyncio.wait_for(apply(driver), timeout=90)
                if not result.get('ok'):
                    raise RuntimeError(result.get('reason') or 'routing did not apply')
                seen, last_check, failures = marker, time.monotonic(), 0
            except Exception:
                failures += 1
                next_retry = time.monotonic() + min(60, 2 ** min(failures, 6))
                log.exception('client routing failed; durable intent retained attempt=%s', failures)
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.25)
        except asyncio.TimeoutError:
            pass


async def public_status(data_dir, client_id: str | None = None) -> dict:
    from agent.auth_scope import row_visible
    state = ClientRoutingState(data_dir)
    rows = await asyncio.to_thread(state.rows)
    tasks = [{'core': 'xray', 'client_id': row['client_id'],
              'status': 'completed' if row.get('applied') == row['version'] else 'queued'}
             for row in rows if row_visible('xray', row['scope'])
             and (not client_id or client_id in set(row.get('aliases', [])) | {row['client_id']})]
    status = 'pending' if any(row['status'] == 'queued' for row in tasks) else ('completed' if tasks else 'not_required')
    return {'success': True, 'status': status, 'tasks': tasks}
