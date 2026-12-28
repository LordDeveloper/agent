from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import stat
import subprocess
import threading
import time
import uuid
from copy import deepcopy
from pathlib import Path
from typing import Any, Callable

import aiofiles
import aiofiles.os

from agent.audit import AuditLog
from agent.auth_scope import DEFAULT_SCOPE, current_scope, scope_is_enforced
from agent.config import AgentSettings, XraySettings
from agent.db import Store
from agent.database.json_codec import decode_json
from agent.drivers.base import CoreDriver
from agent.drivers.xray_http import XrayHttpClient, retain_fresh_online_ips
from agent.errors import AgentError
from agent.models import ClientUsageModel, InboundUsageModel, UsageSnapshotModel
from agent.support import (
    emails_on_other_inbounds,
    normalize_xray_client,
    record_is_enabled,
    xray_client_rows,
    xray_protocol_user,
)
from agent.support.client_identity import (
    apply_panel_identity,
    billing_client_id,
    identity_lookup_keys,
    panel_client_response,
    existing_quota_for_push,
    preserve_pushed_identity,
    publish_document_identity,
    select_quota_meta,
)
from agent.support.disable_reason import mark_panel_disabled
from agent.support.quota import apply_quota_meta, quota_meta_from_client
from agent.support.config_validate import (
    validate_xray_config,
    validate_xray_config_mutation,
    validate_xray_inbound,
)
from agent.support.xray_console import (
    MANAGED_SECTIONS,
    log_file_path,
    redact_secrets,
    restore_redacted_secrets,
    routing_without_rules,
    tail_file,
)
from agent.logutil import get_logger
from agent.support.process import run, service_is_active
from agent.support.proxy_protocol_forwarder import (
    stop_forwarders,
    sync_forwarders_from_inbounds,
)
from agent.asyncutil import READ_BUDGET_SECONDS, bounded_gather, gather_independent, maybe_await, read_deadline
from agent.support import aiofs
from agent.xray_service import api_base_from_config, client_api_base, describe_httpapi_guard, xray_auth_from_config

_TAG_RE = re.compile(r"^inbound-(.+)$")
_XRAY_UNIT = "xray"
_CLIENT_BATCH_MAX = 200
# A handful of clients should not wait on a stats dump of every user.
_SMALL_CLIENT_BATCH = 8
# Overlap per-client Xray writes. Wall time stays near one call, not N calls.
_CLIENT_PARALLELISM = 32
# users/add can return 200 before config.json shows the merged clients.
_PERSIST_CONFIRM_ATTEMPTS = 6
_PERSIST_CONFIRM_DELAY_SECONDS = 0.2


def _payload_requests_zero_baseline(raw: Any) -> bool:
    """True only when the caller explicitly stored a zero traffic baseline."""
    if not isinstance(raw, dict):
        return False
    if "_incoming" not in raw and "_outgoing" not in raw:
        return False
    return int(raw.get("_incoming") or 0) == 0 and int(raw.get("_outgoing") or 0) == 0


def _drain_task(task: asyncio.Task) -> None:
    """Retrieve a cancelled flight's exception so asyncio does not warn."""
    if task.cancelled():
        return
    try:
        task.exception()
    except Exception:
        return
_QUOTA_KIND = "client_quota"
_DISABLED_KIND = "xray_disabled_client"
# One user's Xray lookup. A full inbound dump does not fit in the panel probe.
_RUNTIME_PROBE_SECONDS = 1.0
_QUOTA_INDEX_TTL = 30.0
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_log = get_logger("xray")


def resolve_xray_stats_email(key: str, clients: list[dict[str, Any]]) -> str:
    """Map a panel key to the email Xray uses for online and traffic stats.

    Counters are ``user>>>{email}>>>online``. A protocol UUID or panel primary
    key is not that name. An email key is returned as itself. A UUID is
    returned only when that string is the client's email. An unknown UUID is
    empty so it is not sent to ``/api/stats/online/iplist``.
    """
    wanted = str(key or "").strip()
    if wanted == "":
        return ""
    if not _UUID_RE.match(wanted):
        return wanted
    for client in clients:
        if not isinstance(client, dict):
            continue
        if wanted not in identity_lookup_keys(client) and wanted != str(client.get("uuid") or "").strip():
            continue
        email = str(client.get("email") or "").strip()
        if email:
            return email
    return ""


def _is_missing_user_error(exc: AgentError) -> bool:
    message = str(exc.message or "").lower()
    return int(exc.status or 0) == 404 or "not found" in message or "does not exist" in message or "doesn't exist" in message


def _is_inbound_missing_error(exc: AgentError) -> bool:
    message = str(exc.message or "").lower()
    return "inbound" in message and "not found" in message


def _keep_vless_flow(
    native: dict[str, Any],
    client: dict[str, Any],
    existing: dict[str, Any] | None,
    inbound: dict[str, Any],
    protocol: str,
) -> None:
    """Panel sync often omits flow. Editing the user must not wipe Vision."""
    if str(protocol or "").strip().lower() != "vless":
        return
    flow = str(native.get("flow") or client.get("flow") or "").strip()
    if not flow and isinstance(existing, dict):
        flow = str(existing.get("flow") or "").strip()
    if not flow:
        stream = inbound.get("streamSettings") if isinstance(inbound.get("streamSettings"), dict) else {}
        network = str(stream.get("network") or "tcp").strip().lower()
        security = str(stream.get("security") or "").strip().lower()
        if network == "tcp" and security == "reality":
            flow = "xtls-rprx-vision"
    if flow == "xtls-rprx-vision":
        native["flow"] = flow


def clients_already_on_inbound(
    clients: list[dict[str, Any]],
    by_email: dict[str, dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Rows whose email or id is already on this inbound.

    A brand-new client has no Xray counters. Querying stats for it only adds a
    round trip to create/move, which is what makes a single config feel stuck.
    """
    known: list[dict[str, Any]] = []
    for raw in clients:
        if not isinstance(raw, dict):
            continue
        email = str(raw.get("email") or "").strip()
        cid = str(raw.get("id") or "").strip()
        if (email and email in by_email) or (cid and cid in by_id):
            known.append(raw)
    return known


def _is_existing_user_error(exc: AgentError) -> bool:
    message = str(exc.message or "").lower()
    if _is_missing_user_error(exc):
        return False
    return "already" in message or "duplicate" in message or "exist" in message


class XrayDriver(CoreDriver):
    """
    Xray driver via customized HTTP API.
    Formats/templates stay on the bot; agent applies full inbound/client JSON.
    """

    key = "xray"
    label = "Xray"

    def __init__(
        self,
        settings: AgentSettings,
        audit: AuditLog,
        store: Store,
        client: XrayHttpClient | None = None,
    ):
        self.settings = settings
        self.audit = audit
        self.store = store
        self._client_override = client
        self._client: XrayHttpClient | None = None
        self._client_key: tuple[str, str, str] | None = None
        self._settings_cache: tuple[int | None, XraySettings] | None = None
        self._api_client_gate = asyncio.Lock()
        self._inbound_locks: dict[str, asyncio.Lock] = {}
        self._config_lock = threading.Lock()
        self._config_cache: tuple[str, int, int, int, int, dict[str, Any]] | None = None
        self._inbound_index_config: dict[str, Any] | None = None
        self._inbounds_by_tag: dict[str, tuple[int, dict[str, Any]]] = {}
        self._inbounds_by_id: dict[str, tuple[int, dict[str, Any]]] = {}
        self._usage_identity_cache: tuple[
            dict[str, Any], tuple[tuple[Any, str, tuple[tuple[str, str], ...]], ...]
        ] | None = None
        self._empty_panel_quota_scan: tuple[dict[str, Any], frozenset[str]] | None = None
        # Quota and the traffic worker both used to dump every user's counters.
        # Share one in-flight query and reuse it until the next traffic sample.
        self._usage_gate: asyncio.Lock | None = None
        self._usage_flight: asyncio.Task | None = None
        self._usage_waiters = 0
        self._usage_cache: tuple[float, UsageSnapshotModel] | None = None
        self._billing_usage_cache: tuple[float, UsageSnapshotModel] | None = None
        self._quota_index_cache: tuple[float, dict[str, dict[str, Any]]] | None = None
        self._quota_cache_revision = 0
        # id/uuid/password → email, so a later GET does not list every user.
        self._identity_email: dict[str, str] = {}

    def _resolved_xray_settings(self) -> XraySettings:
        base = self.settings.xray
        config_path = Path(base.config)
        try:
            mtime = config_path.stat().st_mtime_ns
        except OSError:
            mtime = None
        cached = self._settings_cache
        if cached is not None and cached[0] == mtime:
            return cached[1]

        api_base = api_base_from_config(config_path, base.api_base)
        username, password = xray_auth_from_config(config_path, base.username, base.password)
        resolved = XraySettings(
            api_base=api_base,
            username=username,
            password=password,
            binary=base.binary,
            config=base.config,
            timeout=base.timeout,
            connect_timeout=base.connect_timeout,
        )
        self._settings_cache = (mtime, resolved)
        return resolved

    @property
    def client(self) -> XrayHttpClient:
        if self._client_override is not None:
            return self._client_override

        resolved = self._resolved_xray_settings()
        key = (resolved.api_base, resolved.username, resolved.password)
        if self._client is None or self._client_key != key:
            if self._client is not None:
                self._client.close()
            self._client = XrayHttpClient(resolved)
            self._client_key = key
        return self._client

    def _reset_client(self) -> None:
        if self._client_override is not None:
            return
        if self._client is not None:
            self._client.close()
        self._client = None
        self._client_key = None

    async def _ensure_api_ready(self) -> None:
        """Ensure HTTP API is reachable without restarting a live xray.service (keep connections)."""
        try:
            await maybe_await(self.client.system())
            return
        except AgentError:
            pass

        from agent.xray_service import (
            ensure_xray_httpapi_config,
            ensure_xray_running,
            wait_xray_http_api,
        )

        base = self.settings.xray
        config_path = Path(base.config)
        # Sync httpapi block on disk if needed — never restart solely for that drift.
        ensure_xray_httpapi_config(
            config_path,
            api_base=base.api_base,
            username=base.username,
            password=base.password,
        )
        self._reset_client()
        resolved = self._resolved_xray_settings()

        if await service_is_active(_XRAY_UNIT):
            await wait_xray_http_api(
                api_base=resolved.api_base,
                username=resolved.username,
                password=resolved.password,
                attempts=40,
                delay=0.3,
            )
        else:
            await ensure_xray_running(
                binary=base.binary,
                config_path=base.config,
                api_base=base.api_base,
                username=base.username,
                password=base.password,
            )

        self._reset_client()
        await maybe_await(self.client.system())

    def capabilities(self) -> list[str]:
        return [
            "inbounds",
            "protocol_switch",
            "online_clients",
            "client_traffic",
            "ip_logs",
            "backup_restore",
            "config_file",
            "x25519",
            "source_ip_block",
            "routing_rules",
            "routing_replace",
            "routing_test",
            "clients_batch",
            "inbound_preserve_clients",
            "outbounds",
            "xray_console",
            "xray_logs",
        ]

    def installed(self) -> bool:
        return Path(self.settings.xray.binary).is_file() or shutil.which("xray") is not None

    async def _api(self) -> XrayHttpClient:
        # The actual endpoint establishes reachability. A stats/sys preflight
        # can stall a healthy users API for tens of seconds under traffic load.
        # Starting/repairing the service belongs to lifecycle/bootstrap work.
        if self._client_override is not None:
            return self._client_override
        async with self._api_client_gate:
            base = self.settings.xray
            try:
                config = await self._cached_config()
            except AgentError as exc:
                if exc.code != "CONFIG_NOT_FOUND":
                    raise
                config = {}
            block = config.get("httpapi")
            block = block if isinstance(block, dict) else {}
            resolved = XraySettings(
                api_base=client_api_base(str(block.get("listen") or base.api_base), base.api_base),
                username=str(block.get("username") or base.username),
                password=str(block.get("password") or base.password),
                binary=base.binary, config=base.config,
                timeout=base.timeout, connect_timeout=base.connect_timeout,
            )
            cached = self._config_cache
            self._settings_cache = (cached[1] if cached is not None else None, resolved)
            key = (resolved.api_base, resolved.username, resolved.password)
            if self._client is None or self._client_key != key:
                previous = self._client
                self._client = XrayHttpClient(resolved)
                self._client_key = key
                if previous is not None:
                    close = getattr(previous, "aclose", None)
                    if callable(close):
                        await maybe_await(close())
                    else:
                        previous.close()
            return self._client

    async def _api_call(self, name: str, *args: Any, **kwargs: Any) -> Any:
        api = await self._api()
        return await maybe_await(getattr(api, name)(*args, **kwargs))

    async def running(self) -> bool:
        if not self.installed():
            return False
        try:
            await maybe_await(self.client.system())
            return True
        except AgentError:
            return False

    async def version(self) -> str | None:
        binary = self._binary()
        if not binary:
            return None
        try:
            result = await run([binary, "version"], timeout=5, check=False)
            return (result.stdout or result.stderr).strip().split("\n")[0] or None
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None

    async def install(self) -> dict[str, Any]:
        from agent.ops import install_xray

        return await install_xray()

    async def _reconcile_after_start(self) -> None:
        try:
            await self.reconcile_persisted_clients()
        except Exception:
            _log.exception("xray reconciliation failed core=xray")

    async def reconcile_persisted_clients(self) -> dict[str, Any]:
        """Make the running inbound users and config.json describe the same clients.

        Disk clients missing from runtime are added through the HTTP API, which
        persists them. Runtime clients missing from disk are upserted the same way.
        Disabled records are removed through that API. A temporary API failure
        skips that inbound and does not delete anyone.
        """
        from agent.runtime import RuntimeTrace

        path = Path(self.settings.xray.config)
        operation_id = RuntimeTrace.request_id() or "-"
        report: dict[str, Any] = {
            "ok": True,
            "core": "xray",
            "added_runtime": 0,
            "persisted": 0,
            "removed_disabled": 0,
            "skipped": [],
        }
        if not await aiofiles.os.path.isfile(str(path)):
            report["skipped"].append("no_config")
            return report
        _log.info("xray reconciliation started core=xray operation_id=%s", operation_id)
        try:
            config = json.loads(await aiofs.read_text(path))
        except (OSError, json.JSONDecodeError) as exc:
            _log.error(
                "xray reconciliation skipped core=xray reason=invalid_config operation_id=%s error=%s",
                operation_id,
                exc,
            )
            report["ok"] = False
            report["skipped"].append("invalid_config")
            return report
        if not isinstance(config, dict):
            report["ok"] = False
            report["skipped"].append("invalid_config")
            return report

        disabled_emails: set[str] = set()
        for row in await self._disabled_docs():
            email = str(row.get("email") or "").strip()
            if email:
                disabled_emails.add(email)

        for inbound in list(config.get("inbounds") or []):
            if not isinstance(inbound, dict) or self._is_api_inbound(inbound):
                continue
            tag = str(inbound.get("tag") or "").strip()
            if not tag:
                continue
            protocol = self._protocol_of(inbound)
            settings = inbound.get("settings") if isinstance(inbound.get("settings"), dict) else None
            try:
                live_rows = await self._api_call("list_users", tag)
            except AgentError as exc:
                _log.warning(
                    "xray reconciliation skipped core=xray inbound=%s reason=api_unavailable operation_id=%s error=%s",
                    tag,
                    operation_id,
                    exc.message,
                )
                report["skipped"].append(tag)
                report["ok"] = False
                continue
            live = [row for row in (live_rows or []) if isinstance(row, dict)]
            live_emails = {str(row.get("email") or "").strip() for row in live if str(row.get("email") or "").strip()}
            disk = [row for row in xray_client_rows(inbound) if isinstance(row, dict)]
            disk_emails = {str(row.get("email") or "").strip() for row in disk if str(row.get("email") or "").strip()}

            drop = sorted(email for email in disabled_emails if email in live_emails or email in disk_emails)
            if drop:
                for email in drop:
                    try:
                        await self._api_call("remove_users", tag, [email])
                    except AgentError as exc:
                        if _is_missing_user_error(exc):
                            continue
                        _log.warning(
                            "xray reconciliation disable failed core=xray inbound=%s operation_id=%s error=%s",
                            tag,
                            operation_id,
                            exc.message,
                        )
                        report["ok"] = False
                        continue
                try:
                    await self._confirm_httpapi_persisted(tag, [], drop)
                    report["removed_disabled"] += len(drop)
                    live_emails -= set(drop)
                    disk_emails -= set(drop)
                except AgentError as exc:
                    _log.warning(
                        "xray reconciliation disable persist failed core=xray inbound=%s operation_id=%s error=%s",
                        tag,
                        operation_id,
                        exc.message,
                    )
                    report["ok"] = False

            missing_runtime = [
                row
                for row in disk
                if str(row.get("email") or "").strip()
                and str(row.get("email") or "").strip() not in live_emails
                and str(row.get("email") or "").strip() not in disabled_emails
            ]
            if missing_runtime:
                try:
                    await self._api_call(
                        "add_users",
                        tag,
                        missing_runtime,
                        protocol=protocol,
                        inbound_settings=settings,
                        atomic=False,
                        parallel=False,
                    )
                    wanted = [str(row.get("email") or "").strip() for row in missing_runtime]
                    seen, _by_id = await self._visible_user_index(tag, wanted)
                    confirmed = [email for email in wanted if email in seen]
                    report["added_runtime"] += len(confirmed)
                    live_emails.update(confirmed)
                    if len(confirmed) != len(wanted):
                        report["ok"] = False
                        _log.warning(
                            "xray recovery incomplete core=xray inbound=%s added=%s wanted=%s operation_id=%s",
                            tag,
                            len(confirmed),
                            len(wanted),
                            operation_id,
                        )
                    else:
                        _log.info(
                            "xray recovery succeeded core=xray inbound=%s added_runtime=%s operation_id=%s",
                            tag,
                            len(confirmed),
                            operation_id,
                        )
                except AgentError as exc:
                    report["ok"] = False
                    _log.warning(
                        "xray recovery failed core=xray inbound=%s operation_id=%s error=%s",
                        tag,
                        operation_id,
                        exc.message,
                    )

            extras = [
                row
                for row in live
                if str(row.get("email") or "").strip()
                and str(row.get("email") or "").strip() not in disk_emails
                and str(row.get("email") or "").strip() not in disabled_emails
            ]
            if extras:
                try:
                    await self._api_call(
                        "upsert_users",
                        tag,
                        extras,
                        protocol=protocol,
                        inbound_settings=settings,
                    )
                    await self._confirm_httpapi_persisted(tag, extras, [])
                    report["persisted"] += len(extras)
                    _log.info(
                        "xray recovery persisted runtime clients core=xray inbound=%s persisted=%s operation_id=%s",
                        tag,
                        len(extras),
                        operation_id,
                    )
                except AgentError as exc:
                    report["ok"] = False
                    _log.warning(
                        "xray recovery persist failed core=xray inbound=%s operation_id=%s error=%s",
                        tag,
                        operation_id,
                        exc.message,
                    )

        _log.info(
            "xray reconciliation finished core=xray added_runtime=%s persisted=%s removed_disabled=%s operation_id=%s",
            report["added_runtime"],
            report["persisted"],
            report["removed_disabled"],
            operation_id,
        )
        return report

    async def prepare_service_reload(self, binary: str) -> int:
        """Exclude disabled accounts before Xray builds the restored inbounds."""
        disabled_emails = {
            email
            for row in await self.store.list_docs(self.key, _DISABLED_KIND)
            if isinstance(row, dict) and (email := str(row.get("email") or "").strip())
        }
        if not disabled_emails:
            return 0

        config = await self.read_config()
        removed: set[tuple[str, str]] = set()
        for inbound in config.get("inbounds") or []:
            if not isinstance(inbound, dict) or self._is_api_inbound(inbound):
                continue
            tag = str(inbound.get("tag") or "")
            settings = inbound.get("settings")
            if not isinstance(settings, dict):
                continue
            for field in ("clients", "users"):
                clients = settings.get(field)
                if not isinstance(clients, list):
                    continue
                kept = []
                for client in clients:
                    email = str(client.get("email") or "").strip() if isinstance(client, dict) else ""
                    if email in disabled_emails:
                        removed.add((tag, email))
                    else:
                        kept.append(client)
                settings[field] = kept

        if removed:
            # Empty AEAD client arrays are meaningful. Older HTTP API remove
            # handlers serialize the last removed client as null instead.
            await validate_xray_config(binary, config)
            path = Path(self.settings.xray.config)
            await aiofs.atomic_write(path, json.dumps(config, indent=2, ensure_ascii=False) + "\n")
            self._invalidate_config_cache()

        return len(removed)

    async def enforce_disk_clients_on_runtime(
        self,
        *,
        persist_confirm: bool = True,
    ) -> dict[str, Any]:
        """Make the running core match config.json: add missing, remove extra live users."""
        from agent.runtime import RuntimeTrace

        path = Path(self.settings.xray.config)
        operation_id = RuntimeTrace.request_id() or "-"
        report: dict[str, Any] = {
            "ok": True,
            "core": "xray",
            "added_runtime": 0,
            "removed_extra": 0,
            "removed_disabled": 0,
            "skipped": [],
            "errors": [],
        }

        async def _confirm_removed(tag: str, emails: list[str]) -> None:
            if not emails:
                return
            if persist_confirm:
                await self._confirm_httpapi_persisted(tag, [], emails, log_failure=False)
                return
            seen, by_id = await self._visible_user_index(tag, emails)
            still = [email for email in emails if email in seen or email in by_id]
            if still:
                raise AgentError(
                    "EXEC_ERROR",
                    f"Live Xray still lists removed clients on {tag}: {', '.join(still[:3])}",
                    500,
                )
        if not await aiofiles.os.path.isfile(str(path)):
            report["skipped"].append("no_config")
            return report
        try:
            config = json.loads(await aiofs.read_text(path))
        except (OSError, json.JSONDecodeError):
            report["ok"] = False
            report["skipped"].append("invalid_config")
            return report
        if not isinstance(config, dict):
            report["ok"] = False
            report["skipped"].append("invalid_config")
            return report

        disabled_emails: set[str] = set()
        for row in await self._disabled_docs():
            email = str(row.get("email") or "").strip()
            if email:
                disabled_emails.add(email)

        for inbound in list(config.get("inbounds") or []):
            if not isinstance(inbound, dict) or self._is_api_inbound(inbound):
                continue
            tag = str(inbound.get("tag") or "").strip()
            if not tag:
                continue
            protocol = self._protocol_of(inbound)
            settings = inbound.get("settings") if isinstance(inbound.get("settings"), dict) else None
            try:
                live_rows = await self._api_call("list_users", tag)
            except AgentError as exc:
                report["skipped"].append(tag)
                report["errors"].append(f"{tag}: {exc.message}")
                _log.warning(
                    "xray store sync skipped inbound=%s operation_id=%s error=%s",
                    tag,
                    operation_id,
                    exc.message,
                )
                continue
            live = [row for row in (live_rows or []) if isinstance(row, dict)]
            live_emails = {str(row.get("email") or "").strip() for row in live if str(row.get("email") or "").strip()}
            disk = [row for row in xray_client_rows(inbound) if isinstance(row, dict)]
            disk_emails = {str(row.get("email") or "").strip() for row in disk if str(row.get("email") or "").strip()}

            drop = sorted(email for email in disabled_emails if email in live_emails or email in disk_emails)
            if drop:
                removed: list[str] = []
                for email in drop:
                    try:
                        await self._api_call("remove_users", tag, [email])
                        removed.append(email)
                    except AgentError as exc:
                        if _is_missing_user_error(exc):
                            removed.append(email)
                            continue
                        report["ok"] = False
                        report["errors"].append(f"{tag} disable {email}: {exc.message}")
                try:
                    await _confirm_removed(tag, removed)
                    report["removed_disabled"] += len(removed)
                    live_emails -= set(removed)
                except AgentError as exc:
                    report["ok"] = False
                    report["errors"].append(f"{tag}: {exc.message}")

            missing_runtime = [
                row
                for row in disk
                if str(row.get("email") or "").strip()
                and str(row.get("email") or "").strip() not in live_emails
                and str(row.get("email") or "").strip() not in disabled_emails
            ]
            if missing_runtime:
                try:
                    await self._api_call(
                        "add_users",
                        tag,
                        missing_runtime,
                        protocol=protocol,
                        inbound_settings=settings,
                        atomic=False,
                        parallel=False,
                    )
                    wanted = [str(row.get("email") or "").strip() for row in missing_runtime]
                    seen, _by_id = await self._visible_user_index(tag, wanted)
                    confirmed = [email for email in wanted if email in seen]
                    report["added_runtime"] += len(confirmed)
                    if len(confirmed) != len(wanted):
                        report["ok"] = False
                        report["errors"].append(
                            f"{tag}: added {len(confirmed)}/{len(wanted)} clients from disk"
                        )
                except AgentError as exc:
                    report["ok"] = False
                    report["errors"].append(f"{tag} add: {exc.message}")

            extra_emails = sorted(
                email
                for email in live_emails
                if email and email not in disk_emails and email not in disabled_emails
            )
            if extra_emails:
                try:
                    await self._api_call("remove_users", tag, extra_emails)
                    await _confirm_removed(tag, extra_emails)
                    report["removed_extra"] += len(extra_emails)
                except AgentError as exc:
                    if _is_missing_user_error(exc):
                        report["removed_extra"] += len(extra_emails)
                    else:
                        report["ok"] = False
                        report["errors"].append(f"{tag} remove extra: {exc.message}")

        return report

    async def enable(self) -> dict[str, Any]:
        from agent.ops import install_xray
        from agent.xray_service import binary_has_httpapi, ensure_xray_running

        xray = self.settings.xray
        binary = self._binary()
        if not binary or not binary_has_httpapi(binary):
            await install_xray(force=True)

        # Keep-alive: start only when down; never bounce an already-running unit.
        result = await ensure_xray_running(
            binary=xray.binary,
            config_path=xray.config,
            api_base=xray.api_base,
            username=xray.username,
            password=xray.password,
        )
        await self._reconcile_after_start()
        return result

    async def disable(self) -> dict[str, Any]:
        from agent.xray_service import stop_xray_service

        stop_forwarders(self.settings)
        return await stop_xray_service()

    async def restart(self) -> dict[str, Any]:
        from agent.xray_service import restart_xray_service

        xray = self.settings.xray
        result = await restart_xray_service(
            binary=xray.binary,
            config_path=xray.config,
            api_base=xray.api_base,
            username=xray.username,
            password=xray.password,
        )
        await self._reconcile_after_start()
        return result

    def inbound_tag(self, inbound_id: int | str) -> str:
        if isinstance(inbound_id, str) and inbound_id.startswith("inbound-"):
            return inbound_id
        return f"inbound-{inbound_id}"

    def id_from_tag(self, tag: str) -> int | str | None:
        match = _TAG_RE.match(tag)
        if not match:
            return None
        value = match.group(1)
        return int(value) if value.isdigit() else value

    def _binary(self) -> str | None:
        for candidate in (self.settings.xray.binary, shutil.which("xray")):
            if candidate and Path(candidate).is_file():
                return str(candidate)
        return None

    async def _validate_config_mutation(
        self,
        mutate: Callable[[dict[str, Any]], None],
        *,
        inbound: dict[str, Any] | None = None,
    ) -> None:
        if inbound is not None:
            validate_xray_inbound(inbound)

        binary = self._binary()
        if not binary:
            return

        config_path = Path(self.settings.xray.config)
        if not config_path.is_file():
            return

        await validate_xray_config_mutation(binary, config_path, mutate)

    def _replace_inbound_in_config(self, config: dict[str, Any], inbound: dict[str, Any]) -> None:
        tag = str(inbound.get("tag") or "")
        inbounds = config.setdefault("inbounds", [])
        for idx, row in enumerate(inbounds):
            if str(row.get("tag")) == tag:
                inbounds[idx] = inbound
                return
        inbounds.append(inbound)

    async def _confirm_persisted_or_repair(
        self,
        tag: str,
        wire_users: list[dict[str, Any]],
        drop_emails: list[str],
        *,
        protocol: str,
        inbound_settings: dict[str, Any] | None,
    ) -> None:
        """Confirm config.json, and rewrite the inbound once if the HTTP API left it behind.

        users/remove updates settings.clients and can leave the same email in
        settings.users. A disable-only batch has no wire users, but it still
        needs that rewrite or the panel keeps retrying a client that is gone
        from the running inbound.
        """
        try:
            await self._confirm_httpapi_persisted(tag, wire_users, drop_emails, log_failure=False)
            return
        except AgentError as first:
            if not wire_users and not drop_emails:
                raise
            _log.warning(
                "xray persistence repair core=xray inbound=%s upserts=%s removes=%s error=%s",
                tag,
                len(wire_users),
                len(drop_emails),
                first.message,
            )
        await self._commit_clients_to_inbound(
            tag,
            wire_users,
            protocol=protocol,
            inbound_settings=inbound_settings,
            drop_emails=drop_emails,
        )
        await self._confirm_httpapi_persisted(tag, wire_users, drop_emails)

    async def _confirm_httpapi_persisted(
        self,
        tag: str,
        upserts: list[dict[str, Any]],
        remove_emails: list[str],
        *,
        log_failure: bool = True,
    ) -> None:
        """Read config.json after the HTTP API returns.

        Overlapping users/add calls can return 200 before the startup file
        shows every client. This re-reads the file and does not write it.
        """
        from agent.runtime import RuntimeTrace

        emails = [str(email).strip() for email in remove_emails if str(email).strip()]
        native = [row for row in upserts if isinstance(row, dict)]
        if not native and not emails:
            return
        path = Path(self.settings.xray.config)
        operation_id = RuntimeTrace.request_id() or "-"
        if not await aiofiles.os.path.isfile(str(path)):
            _log.info(
                "xray persistence confirm skipped core=xray inbound=%s reason=no_config_file operation_id=%s",
                tag,
                operation_id,
            )
            return
        present = False
        users_ghost = False
        for attempt in range(_PERSIST_CONFIRM_ATTEMPTS):
            present, users_ghost = await self._config_contains_clients(tag, native, emails)
            if present:
                break
            # settings.users still lists an email that settings.clients already
            # dropped. Another read will not change that; rewrite the inbound.
            if users_ghost and not native:
                break
            if attempt + 1 < _PERSIST_CONFIRM_ATTEMPTS:
                await asyncio.sleep(_PERSIST_CONFIRM_DELAY_SECONDS)
        if not present:
            if log_failure:
                _log.error(
                    "xray persistence verification failed core=xray inbound=%s upserts=%s removes=%s operation_id=%s",
                    tag,
                    len(native),
                    len(emails),
                    operation_id,
                )
            if emails and not native:
                detail = "Xray HTTP API returned success but config.json still contains the client"
            elif native and not emails:
                detail = "Xray HTTP API returned success but config.json does not contain the client"
            else:
                detail = "Xray HTTP API returned success but config.json does not match the client change"
            raise AgentError("EXEC_ERROR", detail, 500)
        _log.info(
            "xray persistence confirmed core=xray inbound=%s upserts=%s removes=%s operation_id=%s",
            tag,
            len(native),
            len(emails),
            operation_id,
        )

    async def _config_contains_clients(
        self,
        tag: str,
        upserts: list[dict[str, Any]],
        removed_emails: list[str],
    ) -> tuple[bool, bool]:
        """Return (matches, users_array_ghost).

        users_array_ghost means every removed email is already gone from
        settings.clients and at least one is still copied in settings.users.
        """
        try:
            config = await self._cached_config()
        except AgentError:
            return False, False
        rows: list[dict[str, Any]] = []
        client_emails: set[str] = set()
        user_emails: set[str] = set()
        for inbound in config.get("inbounds") or []:
            if not isinstance(inbound, dict) or str(inbound.get("tag") or "") != tag:
                continue
            rows = [row for row in xray_client_rows(inbound) if isinstance(row, dict)]
            settings = inbound.get("settings") if isinstance(inbound.get("settings"), dict) else {}
            client_emails = self._row_emails(settings.get("clients") or [])
            user_emails = self._row_emails(settings.get("users") or [])
            break
        emails = {str(row.get("email") or "").strip() for row in rows}
        ids = {str(row.get("id") or "").strip() for row in rows}
        removed = [email for email in removed_emails if email]
        for email in removed:
            if email not in emails:
                continue
            leftover_in_clients = any(item in client_emails for item in removed)
            users_ghost = (
                not upserts
                and not leftover_in_clients
                and any(item in user_emails for item in removed)
            )
            return False, users_ghost
        for client in upserts:
            email = str(client.get("email") or "").strip()
            cid = str(client.get("id") or "").strip()
            if email and email in emails:
                continue
            if cid and cid in ids:
                continue
            return False, False
        return True, False

    @staticmethod
    def _row_emails(rows: Any) -> set[str]:
        found: set[str] = set()
        if not isinstance(rows, list):
            return found
        for row in rows:
            if not isinstance(row, dict):
                continue
            email = str(row.get("email") or "").strip()
            if email:
                found.add(email)
        return found

    def _wire_response(
        self,
        client: dict[str, Any],
        native: dict[str, Any],
        by_email: dict[str, dict[str, Any]],
        by_id: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        # Keep internal quota/routing metadata until it has been persisted.
        # Only the final API boundary narrows the response to panel identity.
        response = dict(client)
        response.update(self._response_client(client, by_email, by_id))
        if isinstance(native, dict):
            response["_wire_user"] = native
        return response

    def _reject_unpersisted(self, applied: list[dict[str, Any]], exc: AgentError) -> tuple[int, list[dict[str, str]]]:
        errors: list[dict[str, str]] = []
        for client in applied:
            errors.append({
                "email": str(client.get("email") or ""),
                "id": str(client.get("node_id") or ""),
                "message": exc.message,
            })
        return len(applied), errors

    def _protocol_of(self, inbound: dict[str, Any]) -> str:
        return str(inbound.get("protocol") or "vless").strip().lower()

    def _inbound_lock(self, tag: str) -> asyncio.Lock:
        lock = self._inbound_locks.get(tag)
        if lock is None:
            lock = asyncio.Lock()
            self._inbound_locks[tag] = lock
        return lock

    @staticmethod
    def _is_api_inbound(row: dict[str, Any]) -> bool:
        tag = str(row.get("tag") or "").strip().lower()
        protocol = str(row.get("protocol") or "").strip().lower()
        return tag == "api" or protocol in {"dokodemo-door", "tunnel"}

    def _row_matches_inbound_id(self, row: dict[str, Any], inbound_id: int | str, tag: str) -> bool:
        row_tag = str(row.get("tag") or "").strip()
        return row_tag == tag or str(row.get("id") or "") == str(inbound_id)

    async def list_quota_inbounds(self) -> list[dict[str, Any]]:
        """Quota checks use the on-disk user list, not /api/inbounds/list."""
        inbounds = await self._quota_inbounds_from_cache()
        await self._overlay_quota(inbounds, include_flags=False)
        return inbounds

    async def list_panel_disabled_inbounds(self, disabled_keys: set[str]) -> list[dict[str, Any]]:
        return await self._quota_inbounds_from_cache(disabled_keys=disabled_keys)

    async def _quota_inbounds_from_cache(self, *, disabled_keys: set[str] | None = None) -> list[dict[str, Any]]:
        """Shallow client copies. A full deepcopy of config.json stalls the loop."""
        try:
            config = await self._cached_config()
        except AgentError:
            return []
        disabled_snapshot = frozenset(disabled_keys) if disabled_keys is not None else None
        cached_scan = self._empty_panel_quota_scan
        if disabled_snapshot is not None and cached_scan is not None:
            if cached_scan[0] is config and cached_scan[1] == disabled_snapshot:
                return []

        rows: list[dict[str, Any]] = []
        for raw in config.get("inbounds") or []:
            if not isinstance(raw, dict) or self._is_api_inbound(raw):
                continue
            settings = raw.get("settings") if isinstance(raw.get("settings"), dict) else {}
            clients = [
                dict(client)
                for client in (settings.get("clients") or settings.get("users") or [])
                if isinstance(client, dict) and (
                    disabled_keys is None
                    or not record_is_enabled(client)
                    or str(client.get("id") or "").strip() in disabled_keys
                    or str(client.get("email") or "").strip() in disabled_keys
                )
            ]
            if disabled_keys is not None and not clients:
                continue
            inbound = self._shell_from_row(raw)
            inbound["settings"]["clients"] = clients
            rows.append(inbound)
        if disabled_snapshot is not None:
            self._empty_panel_quota_scan = (config, disabled_snapshot) if not rows else None
        return rows

    async def _inbound_shell(
        self,
        inbound_id: int | str,
        *,
        include_clients: bool = True,
    ) -> dict[str, Any]:
        """Inbound settings from disk (or one live row). Does not list every user."""
        tag = self.inbound_tag(inbound_id)
        try:
            copied = await self._copy_inbound_from_disk(inbound_id, tag, include_clients)
        except AgentError:
            copied = None
        if copied is not None:
            await self._require_visible_inbound(copied)
            return copied
        for row in await self._api_call("list_inbounds", ):
            if not isinstance(row, dict):
                continue
            if self._row_matches_inbound_id(row, inbound_id, tag):
                inbound = self._normalize(row) if include_clients else self._shell_from_row(row)
                await self._require_visible_inbound(inbound)
                return inbound
        raise AgentError("CONFIG_NOT_FOUND", f"Inbound [{inbound_id}] not found", 404)

    async def _require_visible_inbound(self, inbound: dict[str, Any]) -> None:
        if not scope_is_enforced("xray"):
            return
        tag = str(inbound.get("tag") or "")
        scope = await self.store.resource_scope("xray", "inbound", tag)
        if scope != current_scope():
            raise AgentError("CONFIG_NOT_FOUND", f"Inbound [{inbound.get('id')}] not found", 404)

    async def visible_inbounds(self, inbounds: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not scope_is_enforced("xray"):
            return inbounds
        scopes = await self.store.resource_scope_map("xray", "inbound")
        owner = current_scope()
        return [
            row
            for row in inbounds
            if isinstance(row, dict) and scopes.get(str(row.get("tag") or ""), DEFAULT_SCOPE) == owner
        ]

    def _indexed_inbound(
        self, config: dict[str, Any], inbound_id: int | str, tag: str,
    ) -> dict[str, Any] | None:
        if self._inbound_index_config is not config:
            self._inbounds_by_tag.clear()
            self._inbounds_by_id.clear()
            for position, row in enumerate(config.get("inbounds") or []):
                if not isinstance(row, dict):
                    continue
                entry = (position, row)
                self._inbounds_by_tag.setdefault(str(row.get("tag") or "").strip(), entry)
                self._inbounds_by_id.setdefault(str(row.get("id") or ""), entry)
            self._inbound_index_config = config

        tagged = self._inbounds_by_tag.get(tag)
        identified = self._inbounds_by_id.get(str(inbound_id))
        if tagged is not None and (identified is None or tagged[0] <= identified[0]):
            return tagged[1]
        return identified[1] if identified is not None else None

    async def _copy_inbound_from_disk(
        self,
        inbound_id: int | str,
        tag: str,
        include_clients: bool,
    ) -> dict[str, Any] | None:
        config = await self._cached_config()
        row = self._indexed_inbound(config, inbound_id, tag)
        if row is None:
            return None
        return self._normalize(row) if include_clients else self._shell_from_row(row)

    async def _attach_live_users(self, inbound: dict[str, Any]) -> dict[str, Any]:
        tag = str(inbound.get("tag") or "").strip()
        try:
            live = await self._api_call("list_users", tag) if tag else []
        except AgentError:
            live = []
        inbound.setdefault("settings", {})["clients"] = [
            normalize_xray_client(client) for client in live if isinstance(client, dict)
        ]
        return inbound

    @staticmethod
    def _clients_absent_from_index(
        clients: list[dict[str, Any]],
        by_email: dict[str, dict[str, Any]],
        by_id: dict[str, dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Payloads whose email and id are both absent from the inbound already loaded from disk."""
        missing: list[dict[str, Any]] = []
        for raw in clients:
            if not isinstance(raw, dict):
                continue
            email = str(raw.get("email") or "").strip()
            cid = str(raw.get("id") or raw.get("client_link_uuid") or "").strip()
            if (email and email in by_email) or (cid and cid in by_id):
                continue
            missing.append(raw)
        return missing

    async def _lookup_clients_for_batch(
        self,
        tag: str,
        clients: list[dict[str, Any]],
    ) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        emails: list[str] = []
        seen: set[str] = set()
        for raw in clients:
            if not isinstance(raw, dict):
                continue
            email = str(raw.get("email") or "").strip()
            if not email or email in seen:
                continue
            seen.add(email)
            emails.append(email)

        async def lookup(email: str) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
            row = await self._filtered_live_user(tag, email)
            return self._index_user_rows([normalize_xray_client(row)] if row is not None else [])

        parts = await bounded_gather(
            [lambda email=email: lookup(email) for email in emails],
            limit=_CLIENT_PARALLELISM,
        )
        by_email: dict[str, dict[str, Any]] = {}
        by_id: dict[str, dict[str, Any]] = {}
        for part in parts:
            if not isinstance(part, tuple):
                continue
            extra_email, extra_id = part
            by_email.update(extra_email)
            by_id.update(extra_id)
        return by_email, by_id

    async def client_traffic_counters(self, key: str) -> tuple[int, int]:
        """One user's cumulative counters. Does not dump every user on the node."""
        label = str(key or "").strip()
        if not label:
            return 0, 0
        return await self._live_counters_for(label, "")

    async def _live_counters_for(self, email: str, cid: str) -> tuple[int, int]:
        api = await self._api()
        query = getattr(api, "stats_query", None)
        if not callable(query):
            return 0, 0
        for key in (email, cid):
            if not key:
                continue
            try:
                rows = await maybe_await(query(f"user>>>{key}>>>traffic>>>"))
            except Exception:
                continue
            incoming = outgoing = 0
            found = False
            for row in rows or []:
                if not isinstance(row, dict):
                    continue
                name = str(row.get("name") or "")
                try:
                    value = int(row.get("value") or 0)
                except (TypeError, ValueError):
                    continue
                if name.endswith(">>>downlink"):
                    incoming = value
                    found = True
                elif name.endswith(">>>uplink"):
                    outgoing = value
                    found = True
            if found:
                return incoming, outgoing
        return 0, 0

    @staticmethod
    def _clients_of(inbound: dict[str, Any]) -> list[dict[str, Any]]:
        return xray_client_rows(inbound)

    @classmethod
    def _clients_count(cls, inbound: dict[str, Any]) -> int:
        return len(cls._clients_of(inbound))

    def _inbound_summary(self, inbound: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": inbound.get("id"),
            "tag": inbound.get("tag"),
            "port": inbound.get("port"),
            "protocol": inbound.get("protocol"),
            "clients_count": self._clients_count(inbound),
        }

    @staticmethod
    def _strip_client_lists(settings: dict[str, Any] | None) -> dict[str, Any]:
        cleaned = dict(settings or {})
        cleaned.pop("clients", None)
        cleaned.pop("users", None)
        return cleaned

    def _apply_inbound_patch(
        self,
        existing: dict[str, Any],
        payload: dict[str, Any],
        *,
        preserve_clients: bool,
        reset_clients: bool = False,
    ) -> dict[str, Any]:
        """Merge inbound fields; keep existing clients unless explicitly replaced/reset."""
        inbound = deepcopy(existing)
        for key, value in payload.items():
            if key in {"id", "tag", "format", "preserve_clients", "reset_clients", "clients"}:
                continue
            if key == "settings" and isinstance(value, dict):
                continue
            inbound[key] = deepcopy(value)

        inbound["id"] = existing.get("id")
        inbound["tag"] = existing.get("tag") or inbound.get("tag")
        inbound.setdefault("listen", existing.get("listen", "0.0.0.0"))
        inbound.setdefault("streamSettings", existing.get("streamSettings") or {})
        inbound.setdefault("sniffing", existing.get("sniffing") or {})

        existing_clients = self._clients_of(existing)
        incoming_settings = payload.get("settings") if isinstance(payload.get("settings"), dict) else None
        settings = deepcopy(inbound.get("settings") or {})
        if incoming_settings is not None:
            settings.update(self._strip_client_lists(incoming_settings))
            if reset_clients:
                settings["clients"] = [
                    normalize_xray_client(c) for c in (incoming_settings.get("clients") or incoming_settings.get("users") or [])
                ]
            elif "clients" in incoming_settings or "users" in incoming_settings:
                if preserve_clients:
                    settings["clients"] = [normalize_xray_client(c) for c in existing_clients]
                else:
                    settings["clients"] = [
                        normalize_xray_client(c)
                        for c in (incoming_settings.get("clients") or incoming_settings.get("users") or [])
                    ]
            elif preserve_clients:
                settings["clients"] = [normalize_xray_client(c) for c in existing_clients]
        elif preserve_clients or not reset_clients:
            settings["clients"] = [normalize_xray_client(c) for c in existing_clients]
        inbound["settings"] = settings
        return inbound

    async def _edit_inbound_preserving(self, inbound: dict[str, Any], *, preserve_clients: bool) -> None:
        self._pause_proxy_forwarders()
        try:
            api_payload = self._wire_inbound(inbound)
            if preserve_clients:
                # Xray-core preserve_clients merges runtime/disk users. Keep those
                # rows out of xray run -test too, or the test sits past the panel timeout.
                settings = dict(api_payload.get("settings") or {})
                settings.pop("clients", None)
                settings.pop("users", None)
                api_payload["settings"] = settings
            await self._validate_config_mutation(
                lambda cfg: self._replace_inbound_in_config(cfg, api_payload),
                inbound=api_payload,
            )
            await self._api_call(
                "edit_inbounds",
                [api_payload],
                preserve_clients=preserve_clients,
            )
        finally:
            await self._resume_proxy_forwarders()

    def _wire_clients(self, inbound: dict[str, Any], clients: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        protocol = self._protocol_of(inbound)
        settings = inbound.get("settings") or {}
        rows = clients if clients is not None else settings.get("clients") or settings.get("users") or []
        return [
            xray_protocol_user(protocol, client, inbound_settings=settings)
            for client in rows
        ]

    def _wire_inbound(self, inbound: dict[str, Any]) -> dict[str, Any]:
        payload = deepcopy(inbound)
        payload.pop("id", None)
        for key in (
            "format",
            "remark",
            "is_enabled",
            "enable",
            "expiryTime",
            "expires_at",
            "total",
            "up",
            "down",
            "incoming",
            "outgoing",
            "skip_template",
            "clientMethod",
            "share",
            "acceptProxyProtocol",
            "extra",
            "preserve_clients",
            "reset_clients",
        ):
            payload.pop(key, None)

        stream = payload.get("streamSettings")
        if isinstance(stream, dict):
            # Panel-only share hosts; Xray streamConfig rejects this key.
            stream.pop("domainSettings", None)

        settings = payload.setdefault("settings", {})
        native = self._wire_clients(payload)
        settings["clients"] = native
        # users/remove does not edit this duplicate. An empty list clears a
        # copy left by older writes so a later disable can leave the file.
        settings["users"] = []
        protocol = self._protocol_of(payload)
        if protocol == "vless":
            settings.setdefault("decryption", "none")
        if protocol in {"shadowsocks", "ss"}:
            method = str(settings.get("method") or "").strip()
            clients = settings.get("clients") or settings.get("users") or []
            if method == "":
                if "method" in settings:
                    # Blank method key breaks Xray; AEAD multi-user omits it.
                    if clients:
                        settings.pop("method", None)
                        if str(settings.get("password") or "").strip() == "":
                            settings.pop("password", None)
                    else:
                        settings["method"] = "chacha20-ietf-poly1305"
            settings.setdefault("network", "tcp,udp")
        return payload

    def _normalize(self, row: dict[str, Any]) -> dict[str, Any]:
        inbound = deepcopy(row)
        tag = str(inbound.get("tag") or "")
        inbound_id = self.id_from_tag(tag)
        if inbound_id is not None:
            inbound["id"] = inbound_id
        elif "id" not in inbound:
            inbound["id"] = tag
        inbound.setdefault("settings", {})
        inbound["settings"]["clients"] = [
            normalize_xray_client(client) for client in inbound["settings"].get("clients") or inbound["settings"].get("users") or []
        ]
        return inbound

    async def list_inbounds(self) -> list[dict[str, Any]]:
        inbounds = [self._normalize(row) for row in await self._api_call("list_inbounds", )]
        await self._overlay_quota(inbounds, include_flags=False)
        return inbounds

    async def sync_proxy_protocol_forwarders(self) -> dict[str, Any]:
        try:
            return sync_forwarders_from_inbounds(await self.list_inbounds(), settings=self.settings)
        except AgentError as exc:
            _log.warning("pp-forward sync skipped: %s", exc.message)
            return {"enabled": True, "rules": 0, "running": False, "error": exc.code}

    def _pause_proxy_forwarders(self) -> None:
        """Release public listen ports before Xray rebinding (port-1 conflicts)."""
        stop_forwarders(self.settings)

    async def _resume_proxy_forwarders(self) -> None:
        try:
            await self.sync_proxy_protocol_forwarders()
        except Exception as exc:  # noqa: BLE001 — best-effort restore after failed edit
            _log.warning("pp-forward resync failed: %s", exc)

    async def get_inbound(self, inbound_id: int | str, *, include_clients: bool = True) -> dict[str, Any]:
        inbound = await self._inbound_shell(inbound_id, include_clients=include_clients)
        if not include_clients:
            return inbound
        inbound = await self._attach_live_users(inbound)
        await self._overlay_quota([inbound], include_flags=False)
        return inbound

    async def _batch_inbound(self, inbound_id: int | str) -> dict[str, Any]:
        """One inbound plus its live users. Prefer targeted lookups for upserts."""
        return await self._attach_live_users(await self._inbound_shell(inbound_id))

    async def create_inbound(self, payload: dict[str, Any]) -> dict[str, Any]:
        payload = {
            k: v
            for k, v in payload.items()
            if k not in {"format", "preserve_clients", "reset_clients"}
        }
        if not payload.get("protocol"):
            raise AgentError("VALIDATION_ERROR", "protocol is required; send full inbound config from the client")
        if not payload.get("port"):
            raise AgentError("VALIDATION_ERROR", "port is required")

        inbound_id = payload.get("id")
        if inbound_id is None:
            existing_ids: list[int] = []
            for row in await self.list_inbounds():
                try:
                    existing_ids.append(int(row.get("id", 0)))
                except (TypeError, ValueError):
                    continue
            inbound_id = max(existing_ids + [0]) + 1

        inbound = deepcopy(payload)
        inbound["id"] = inbound_id
        inbound["tag"] = inbound.get("tag") or self.inbound_tag(inbound_id)
        inbound.setdefault("listen", "0.0.0.0")
        inbound.setdefault("settings", {})
        clients = [normalize_xray_client(c) for c in inbound["settings"].get("clients") or []]
        inbound["settings"]["clients"] = clients
        inbound.setdefault("streamSettings", {})
        inbound.setdefault("sniffing", {})

        api_payload = self._wire_inbound(inbound)
        await self._validate_config_mutation(
            lambda cfg: self._replace_inbound_in_config(cfg, api_payload),
            inbound=api_payload,
        )
        self._pause_proxy_forwarders()
        try:
            await self._api_call("add_inbounds", [api_payload])
        finally:
            await self._resume_proxy_forwarders()
        await self.store.bind_resource_scope("xray", "inbound", str(inbound.get("tag") or ""))
        await self.audit.record("create", f"xray/inbound/{inbound_id}")
        return await self.get_inbound(inbound_id)

    async def _inbound_for_settings_edit(
        self,
        inbound_id: int | str,
        *,
        preserve_clients: bool,
    ) -> dict[str, Any]:
        """Port/stream edits must not list every user. That dump returns no bytes until it finishes."""
        if preserve_clients:
            return await self._inbound_shell(inbound_id, include_clients=False)
        return await self.get_inbound(inbound_id)

    async def _inbound_after_settings_edit(
        self,
        inbound_id: int | str,
        *,
        preserve_clients: bool,
    ) -> dict[str, Any]:
        """Disk copy of the inbound. Skip the live user dump; that call is what times out."""
        if preserve_clients:
            return await self._inbound_shell(inbound_id, include_clients=True)
        return await self.get_inbound(inbound_id)

    async def update_inbound(self, inbound_id: int | str, payload: dict[str, Any]) -> dict[str, Any]:
        preserve_clients = bool(payload.get("preserve_clients", True))
        reset_clients = bool(payload.get("reset_clients", False))
        if reset_clients:
            preserve_clients = False

        existing = await self._inbound_for_settings_edit(inbound_id, preserve_clients=preserve_clients)
        tag = str(existing.get("tag") or self.inbound_tag(inbound_id))

        async with self._inbound_lock(tag):
            existing = await self._inbound_for_settings_edit(inbound_id, preserve_clients=preserve_clients)
            inbound = self._apply_inbound_patch(
                existing,
                payload,
                preserve_clients=preserve_clients,
                reset_clients=reset_clients,
            )
            await self._edit_inbound_preserving(inbound, preserve_clients=preserve_clients)
            await self.audit.record("update", f"xray/inbound/{inbound_id}")
            return await self._inbound_after_settings_edit(inbound_id, preserve_clients=preserve_clients)

    async def refresh_inbound(self, inbound_id: int | str, payload: dict[str, Any]) -> dict[str, Any]:
        """Rebuild protocol/stream for an inbound without delete+create when possible."""
        reset_clients = bool(payload.pop("reset_clients", False))
        preserve_clients = not reset_clients
        existing = await self._inbound_for_settings_edit(inbound_id, preserve_clients=preserve_clients)
        tag = str(existing.get("tag") or self.inbound_tag(inbound_id))
        payload = {k: v for k, v in payload.items() if k != "format"}
        payload.setdefault("port", existing.get("port"))

        async with self._inbound_lock(tag):
            existing = await self._inbound_for_settings_edit(inbound_id, preserve_clients=preserve_clients)
            inbound = self._apply_inbound_patch(
                existing,
                payload,
                preserve_clients=preserve_clients,
                reset_clients=reset_clients,
            )
            # Prefer in-place edit so clients stay attached and we avoid remove+add churn.
            await self._edit_inbound_preserving(inbound, preserve_clients=preserve_clients)
            await self.audit.record("update", f"xray/inbound/{inbound_id}/refresh")
            return await self._inbound_after_settings_edit(inbound_id, preserve_clients=preserve_clients)

    async def patch_inbound_settings(self, inbound_id: int | str, payload: dict[str, Any]) -> dict[str, Any]:
        """Update port/stream/sniffing/settings without rewriting client lists."""
        payload = dict(payload or {})
        payload["preserve_clients"] = True
        payload.pop("reset_clients", None)
        started = time.perf_counter()
        inbound = await self.update_inbound(inbound_id, payload)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        summary = self._inbound_summary(inbound)
        await self.audit.record("update", f"xray/inbound/{inbound_id}/settings", detail=f"ms={elapsed_ms};clients={summary.get('clients_count')}")
        return summary

    async def delete_inbound(self, inbound_id: int | str) -> bool:
        inbound = await self.get_inbound(inbound_id)
        self._pause_proxy_forwarders()
        try:
            await self._api_call("remove_inbounds", [str(inbound.get("tag"))])
        finally:
            await self._resume_proxy_forwarders()
        await self.store.delete_resource_scope("xray", "inbound", str(inbound.get("tag") or ""))
        await self.audit.record("delete", f"xray/inbound/{inbound_id}")
        return True

    def _find_client(self, inbound: dict[str, Any], client_key: str) -> dict[str, Any] | None:
        for client in self._clients_of(inbound):
            if self._row_matches_key(client, client_key):
                return client
        return None

    @staticmethod
    def _row_matches_key(client: dict[str, Any], key: str) -> bool:
        # VLESS/VMess use id. Shadowsocks and Trojan use email, and the panel
        # node_id is often stored only as the user password.
        wanted = str(key or "").strip()
        if not wanted:
            return False
        return wanted in identity_lookup_keys(client) or wanted in {
            str(client.get("uuid") or "").strip(),
        }

    async def _lookup_keys_for_panel_id(self, key: str) -> list[str]:
        wanted = str(key or "").strip()
        if not wanted:
            return []
        keys = {wanted}
        # Panel node_id is the quota PK. Avoid loading every quota to resolve
        # this common path; retain alias scanning for older protocol/email keys.
        row = await self.store.get_doc(self.key, _QUOTA_KIND, wanted)
        if isinstance(row, dict):
            keys.update(identity_lookup_keys(row))
            return [wanted, *sorted(keys - {wanted})]
        index = await self._quota_index()
        for row in index.values():
            if wanted in identity_lookup_keys(row):
                keys.update(identity_lookup_keys(row))
        return list(keys)

    async def get_client_record(self, inbound_id: int | str, client_key: str) -> dict[str, Any]:
        """One client. Disk and a filtered users query; never the whole inbound.

        ``_presence`` is where the row was read (config, runtime, disabled).
        ``_runtime`` is whether that user is attached to Xray right now
        (present, absent, unknown). A config hit is not proof of activation.
        """
        key = str(client_key or "").strip()
        if not key:
            raise AgentError("VALIDATION_ERROR", "client key is required", 422)

        tag = self.inbound_tag(inbound_id)
        aliases = await self._lookup_keys_for_panel_id(key)
        disk_client: dict[str, Any] | None = None
        for alias in aliases:
            try:
                disk_client = await self._client_copy_from_disk(inbound_id, alias)
            except AgentError:
                disk_client = None
            if disk_client is not None:
                break

        if disk_client is not None:
            row = await self._with_stored_quota(disk_client, include_flags=True)
            self._remember_identities([row])
            email = str(row.get("email") or "").strip()
            if record_is_enabled(row):
                runtime = await self._probe_runtime(tag, email)
            else:
                runtime = "absent"
            return self._annotate_record(row, "config", runtime)

        probe_email = self._probe_email(aliases)
        if probe_email:
            live = await self._filtered_live_user(tag, probe_email)
            if live is not None:
                row = await self._live_client_record(normalize_xray_client(live), probe_email)
                self._remember_identities([row])
                return self._annotate_record(row, "runtime", "present")

        for alias in aliases:
            stored = await self._find_disabled_client(alias)
            if stored is not None:
                self._remember_identities([stored])
                return self._annotate_record(stored, "disabled", "absent")

        raise AgentError("CLIENT_NOT_FOUND", f"Client [{key}] not found", 404)

    @staticmethod
    def _annotate_record(row: dict[str, Any], presence: str, runtime: str) -> dict[str, Any]:
        annotated = dict(row)
        annotated["_presence"] = presence
        annotated["_runtime"] = runtime
        return annotated

    def _probe_email(self, aliases: list[str]) -> str:
        for alias in aliases:
            remembered = self._identity_email.get(alias, "")
            if remembered:
                return remembered
        for alias in aliases:
            if alias and not _UUID_RE.match(alias):
                return alias
        return ""

    async def _probe_runtime(self, tag: str, email: str) -> str:
        """present, absent, or unknown. Unknown means the users API did not answer in time."""
        email = str(email or "").strip()
        if email == "" or tag == "":
            return "unknown"
        try:
            users = await asyncio.wait_for(
                self._api_call("list_users", tag, email),
                timeout=_RUNTIME_PROBE_SECONDS,
            )
        except (asyncio.TimeoutError, AgentError):
            return "unknown"
        except Exception:
            return "unknown"
        for user in users or []:
            if isinstance(user, dict) and self._row_matches_key(user, email):
                return "present"
        return "absent"

    async def _filtered_live_user(self, tag: str, email: str) -> dict[str, Any] | None:
        """Email-filtered users query. An unmatched UUID must not list the inbound."""
        email = str(email or "").strip()
        if email == "":
            return None
        try:
            users = await asyncio.wait_for(
                self._api_call("list_users", tag, email),
                timeout=_RUNTIME_PROBE_SECONDS,
            )
        except (asyncio.TimeoutError, AgentError):
            return None
        except Exception:
            return None
        for user in users or []:
            if isinstance(user, dict) and self._row_matches_key(user, email):
                return user
        return None

    def _remember_identities(self, clients: list[dict[str, Any]]) -> None:
        for client in clients:
            if not isinstance(client, dict):
                continue
            email = str(client.get("email") or "").strip()
            if email == "":
                continue
            for field in ("id", "uuid", "node_id", "password", "client_link_uuid", "agent_id"):
                value = str(client.get(field) or "").strip()
                if value:
                    self._identity_email[value] = email
            self._identity_email[email] = email
        if len(self._identity_email) > 50000:
            self._identity_email.clear()

    async def _client_copy_from_disk(self, inbound_id: int | str, key: str) -> dict[str, Any] | None:
        """One client off the cached document. Does not copy the rest of the file."""
        config = await self._cached_config()
        inbound = self._indexed_inbound(config, inbound_id, self.inbound_tag(inbound_id))
        client = self._find_client(inbound, key) if inbound is not None else None
        return normalize_xray_client(client) if client is not None else None

    async def _live_client_record(self, client: dict[str, Any], key: str) -> dict[str, Any]:
        row = await self._with_stored_quota(client, include_flags=True)
        row["is_enabled"] = True
        await self._forget_disabled_keys([
            key,
            str(row.get("id") or ""),
            str(row.get("email") or ""),
            str(row.get("password") or ""),
        ])
        return row

    async def _find_live_user(self, tag: str, key: str) -> dict[str, Any] | None:
        user = await self._filtered_live_user(tag, key)
        if user is not None:
            return user
        remembered = self._identity_email.get(key, "")
        if remembered and remembered != key:
            return await self._filtered_live_user(tag, remembered)
        return None

    async def diagnose_client(self, client_key: str, inbound_id: int | str | None = None) -> dict[str, Any]:
        from agent.support.client_diagnose import diagnose_xray_client, diagnose_xray_clients_by_key

        key = str(client_key or "").strip()
        if not key:
            raise ValueError("client key is required")

        if inbound_id is not None and str(inbound_id).strip() != "":
            return await diagnose_xray_client(self, inbound_id, key)

        return await diagnose_xray_clients_by_key(self, key)

    async def trace_client(
        self,
        client_key: str,
        inbound_id: int | str | None = None,
        destination: str | None = None,
    ) -> dict[str, Any]:
        from agent.support.traffic_trace import trace_xray_client

        key = str(client_key or "").strip()
        if not key:
            raise ValueError("client key is required")
        return await trace_xray_client(self, key, inbound_id=inbound_id, destination=destination)

    def _index_clients(self, inbound: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        by_email: dict[str, dict[str, Any]] = {}
        by_id: dict[str, dict[str, Any]] = {}
        for client in self._clients_of(inbound):
            email = str(client.get("email") or "").strip()
            cid = str(client.get("id") or "").strip()
            if email:
                by_email[email] = client
            if cid:
                by_id[cid] = client
        return by_email, by_id

    def _index_user_rows(
        self, rows: list[dict[str, Any]]
    ) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        by_email: dict[str, dict[str, Any]] = {}
        by_id: dict[str, dict[str, Any]] = {}
        for user in rows:
            if not isinstance(user, dict):
                continue
            email = str(user.get("email") or "").strip()
            cid = str(user.get("id") or user.get("uuid") or "").strip()
            password = str(user.get("password") or "").strip()
            if email:
                by_email[email] = user
            if cid:
                by_id[cid] = user
            elif password:
                by_id[password] = user
        return by_email, by_id

    async def _visible_user_index(
        self,
        tag: str,
        emails: list[str] | None = None,
    ) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        """Targeted user reads when emails are supplied; full lists only for maintenance."""
        wanted = [str(email).strip() for email in (emails or []) if str(email).strip()]
        try:
            if wanted:
                wanted = list(dict.fromkeys(wanted))
                parts = await bounded_gather(
                    [lambda email=email: self._api_call("list_users", tag, email) for email in wanted],
                    limit=_CLIENT_PARALLELISM,
                )
                rows: list[dict[str, Any]] = []
                for part in parts:
                    if isinstance(part, Exception):
                        raise part
                    rows.extend(part or [])
            else:
                rows = await self._api_call("list_users", tag)
        except AgentError as exc:
            # Unavailability is not proof of absence. Never turn a timed-out
            # verification into a full inbound rewrite or a successful delete.
            if exc.status in {400, 404, 422} and _is_missing_user_error(exc) and not _is_inbound_missing_error(exc):
                return {}, {}
            raise
        return self._index_user_rows(rows)

    def _response_client(
        self,
        client: dict[str, Any],
        by_email: dict[str, dict[str, Any]],
        by_id: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        """Return panel identity (agent id + node_id) after verifying live Xray row."""
        email = str(client.get("email") or "").strip()
        cid = str(client.get("id") or "").strip()
        row = by_email.get(email) if email else None
        if row is None and cid:
            row = by_id.get(cid)
        stamped = dict(client)
        if isinstance(row, dict):
            live_id = str(row.get("id") or row.get("uuid") or "").strip()
            live_email = str(row.get("email") or "").strip()
            if live_id:
                stamped["id"] = live_id
            if live_email:
                stamped["email"] = live_email
        return panel_client_response(stamped)

    def _client_uuid_visible(
        self,
        client: dict[str, Any],
        by_id: dict[str, dict[str, Any]],
        by_email: dict[str, dict[str, Any]],
    ) -> bool:
        cid = str(client.get("id") or "").strip()
        email = str(client.get("email") or "").strip()
        password = str(client.get("password") or "").strip()
        if cid and cid in by_id:
            return True
        if password and password in by_id:
            return True
        row = by_email.get(email) if email else None
        if row is None:
            return False
        # Shadowsocks and Trojan have no uuid on the user. An email hit is this
        # client. A VLESS row with a different id is a different client.
        live_id = str(row.get("id") or row.get("uuid") or "").strip()
        if not live_id:
            return True
        return bool(cid) and live_id == cid

    async def _commit_clients_to_inbound(
        self,
        tag: str,
        clients: list[dict[str, Any]],
        *,
        protocol: str,
        inbound_settings: dict[str, Any] | None,
        drop_emails: list[str] | None = None,
    ) -> None:
        """Write the inbound user list so config.json matches the HTTP API.

        ``clients`` are rows that must be present. ``drop_emails`` are rows
        that must be absent from both settings.clients and settings.users.
        """
        current: dict[str, Any] | None = None
        for row in await self._api_call("list_inbounds", ):
            if str(row.get("tag") or "").strip() == tag:
                current = row
                break
        if current is None:
            raise AgentError("CONFIG_NOT_FOUND", f"Inbound [{tag}] not found", 404)

        by_email, by_id = self._index_user_rows(self._clients_of(current))
        try:
            extra_email, extra_id = self._index_user_rows(await self._api_call("list_users", tag))
        except AgentError:
            extra_email, extra_id = {}, {}
        for email, row in extra_email.items():
            by_email.setdefault(email, row)
        for cid, row in extra_id.items():
            by_id.setdefault(cid, row)

        for raw in clients:
            if not isinstance(raw, dict):
                continue
            native = xray_protocol_user(protocol, raw, inbound_settings=inbound_settings)
            email = str(native.get("email") or "").strip()
            cid = str(native.get("id") or "").strip()
            stale = by_email.get(email) if email else None
            stale_id = str((stale or {}).get("id") or "").strip()
            if stale is not None and cid and stale_id and stale_id != cid:
                by_email.pop(email, None)
                by_id.pop(stale_id, None)
            if cid and cid in by_id:
                old_email = str(by_id[cid].get("email") or "").strip()
                if old_email:
                    by_email.pop(old_email, None)
                by_id.pop(cid, None)
            if email:
                by_email[email] = native
            if cid:
                by_id[cid] = native

        drop = {str(email).strip() for email in (drop_emails or []) if str(email).strip()}
        if drop:
            for email in list(by_email):
                if email not in drop:
                    continue
                row = by_email.pop(email)
                cid = str(row.get("id") or "").strip() if isinstance(row, dict) else ""
                if cid and by_id.get(cid) is row:
                    by_id.pop(cid, None)
            for cid, row in list(by_id.items()):
                if str(row.get("email") or "").strip() in drop:
                    by_id.pop(cid, None)

        deduped: list[dict[str, Any]] = []
        seen: set[int] = set()
        for row in list(by_email.values()) + list(by_id.values()):
            marker = id(row)
            if marker in seen:
                continue
            seen.add(marker)
            deduped.append(row)

        settings = dict(current.get("settings") or {})
        if isinstance(inbound_settings, dict):
            for key, value in inbound_settings.items():
                if key not in {"clients", "users"}:
                    settings[key] = value
        settings["clients"] = deduped
        settings["users"] = []
        if str(protocol or "").lower() == "vless":
            settings.setdefault("decryption", "none")

        payload = dict(current)
        for key in (
            "id",
            "remark",
            "is_enabled",
            "enable",
            "expiryTime",
            "expires_at",
            "total",
            "up",
            "down",
            "incoming",
            "outgoing",
            "format",
            "preserve_clients",
            "reset_clients",
        ):
            payload.pop(key, None)
        stream = payload.get("streamSettings")
        if isinstance(stream, dict):
            stream = dict(stream)
            stream.pop("domainSettings", None)
            payload["streamSettings"] = stream
        payload["tag"] = tag
        payload["protocol"] = str(current.get("protocol") or protocol)
        payload["settings"] = settings
        await self._api_call("edit_inbounds", [payload], preserve_clients=False)

    async def _write_client_rows(
        self,
        op: str,
        tag: str,
        rows: list[dict[str, Any]],
        *,
        protocol: str,
        inbound_settings: Any,
    ) -> dict[int, str]:
        """One users/add or users/edit for the whole chunk.

        A separate HTTP call per client rewrites config.json once per user.
        Xray applies the list in a single merge.
        """
        if not rows:
            return {}
        method = "edit_users" if op == "edit" else "add_users"
        try:
            await self._api_call(
                method,
                tag,
                rows,
                protocol=protocol,
                inbound_settings=inbound_settings,
                atomic=False,
                parallel=False,
            )
        except AgentError as exc:
            if len(rows) == 1 or exc.status == 413 or exc.status >= 500 or exc.code == "INVALID_CREDENTIALS":
                return {index: exc.message for index in range(len(rows))}
            raise
        except Exception as exc:  # noqa: BLE001
            return {index: f"{type(exc).__name__}: {exc}" for index in range(len(rows))}
        return {}

    async def _apply_clients_bulk(
        self,
        op: str,
        tag: str,
        rows: list[dict[str, Any]],
        meta: list[dict[str, Any]],
        *,
        protocol: str,
        inbound_settings: Any,
    ) -> tuple[int, int, list[dict[str, str]], list[dict[str, Any]]]:
        write_errors = await self._write_client_rows(
            op,
            tag,
            rows,
            protocol=protocol,
            inbound_settings=inbound_settings,
        )

        # An add/edit HTTP 200 is not enough. Xray often reports succeeded while
        # the panel uuid is still absent, and an email-only hit is a different client.
        # Repair every missing row with one inbound write, not another API call each.
        pairs = list(zip(rows, meta))
        succeeded = len(pairs)
        failed = 0
        errors: list[dict[str, str]] = []
        pending: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for index, (row, client) in enumerate(pairs):
            message = write_errors.get(index)
            if message is None:
                pending.append((row, client))
                continue
            succeeded -= 1
            failed += 1
            errors.append({
                "email": str(client.get("email") or ""),
                "id": str(client.get("id") or ""),
                "message": message,
            })
        if not pending:
            return max(0, succeeded), failed, errors, []

        verify_emails = [str(client.get("email") or "").strip() for _row, client in pending]
        by_email, by_id = await self._visible_user_index(tag, verify_emails)
        missing: list[tuple[dict[str, Any], dict[str, Any]]] = []
        kept: list[dict[str, Any]] = []
        for row, client in pending:
            if self._client_uuid_visible(client, by_id, by_email):
                kept.append(self._wire_response(client, row, by_email, by_id))
            else:
                missing.append((row, client))

        commit_error: str | None = None
        if missing:
            try:
                await self._commit_clients_to_inbound(
                    tag,
                    [row for row, _client in missing],
                    protocol=protocol,
                    inbound_settings=inbound_settings if isinstance(inbound_settings, dict) else None,
                )
            except AgentError as exc:
                commit_error = exc.message
            by_email, by_id = await self._visible_user_index(
                tag,
                [str(client.get("email") or "").strip() for _row, client in missing],
            )
            for row, client in missing:
                email = str(client.get("email") or "")
                if self._client_uuid_visible(client, by_id, by_email):
                    kept.append(self._wire_response(client, row, by_email, by_id))
                    continue
                succeeded -= 1
                failed += 1
                errors.append(
                    {
                        "email": email,
                        "id": str(client.get("id") or ""),
                        "message": commit_error or "client was not created on the inbound",
                    }
                )

        return max(0, succeeded), failed, errors, kept

    async def add_client(self, inbound_id: int | str, client: dict[str, Any]) -> dict[str, Any]:
        result = await self.batch_clients(inbound_id, [client], mode="upsert")
        if result.get("failed"):
            errors = result.get("errors") or []
            message = errors[0].get("message") if errors else "client upsert failed"
            raise AgentError("VALIDATION_ERROR", str(message), 422)
        rows = result.get("clients") or []
        return rows[0] if rows else normalize_xray_client(client)

    async def batch_clients(
        self,
        inbound_id: int | str,
        clients: list[dict[str, Any]],
        *,
        mode: str = "upsert",
        atomic: bool = False,
    ) -> dict[str, Any]:
        mode_key = str(mode or "upsert").strip().lower()
        if mode_key == "edit":
            mode_key = "update"
        if mode_key not in {"upsert", "add", "update"}:
            raise AgentError("VALIDATION_ERROR", "mode must be upsert|add|edit|update", 422)
        if len(clients) > _CLIENT_BATCH_MAX:
            raise AgentError(
                "PAYLOAD_TOO_LARGE",
                f"client batch limit is {_CLIENT_BATCH_MAX} per request",
                413,
            )

        from agent.support.client_routing import validate as validate_client_routing
        for raw in clients:
            if isinstance(raw, dict) and 'routing' in raw:
                validate_client_routing(raw['routing'])

        inbound = await self._inbound_shell(inbound_id, include_clients=False)
        tag = str(inbound["tag"])
        protocol = self._protocol_of(inbound)
        # Protocol change keeps the email and adds a new uuid on another inbound.
        # Drop that email everywhere else first, or the old protocol stays usable.
        await self._release_emails_from_other_inbounds(
            [str(raw.get("email") or "") for raw in clients if isinstance(raw, dict)],
            tag,
        )
        started = time.perf_counter()
        succeeded = 0
        failed = 0
        errors: list[dict[str, str]] = []
        applied: list[dict[str, Any]] = []

        self._traffic_index_cache = None
        # The grouped stats query used to run while this inbound lock was held,
        # so the next sync on the same inbound wrote nothing until every user
        # on the node had been counted.
        traffic_index: dict[str, dict[str, int]] = {}
        needs_live_baseline = any(_payload_requests_zero_baseline(raw) for raw in clients)
        if needs_live_baseline and len(clients) > _SMALL_CLIENT_BATCH:
            _log.info(
                "xray batch loading full user traffic index tag=%s clients=%s",
                tag,
                len(clients),
            )
            traffic_index = await self._user_traffic_index()
        lock = self._inbound_lock(tag)
        if lock.locked():
            _log.warning("xray inbound lock busy tag=%s clients=%s", tag, len(clients))
        wait_started = time.perf_counter()
        async with lock:
            waited_ms = (time.perf_counter() - wait_started) * 1000
            if waited_ms >= 500:
                _log.warning("xray inbound lock acquired tag=%s waited_ms=%.0f", tag, waited_ms)
            inbound = await self._inbound_shell(inbound_id)
            inbound = await self._ensure_shadowsocks_method(inbound)
            by_email, by_id = self._index_clients(inbound)
            unresolved = self._clients_absent_from_index(clients, by_email, by_id)
            if unresolved:
                (live_email, live_id), quota_index = await gather_independent(
                    self._lookup_clients_for_batch(tag, unresolved),
                    self._quota_index(),
                )
                by_email.update(live_email)
                by_id.update(live_id)
            else:
                quota_index = await self._quota_index()
            # One client update does not need every user's counters.
            # New rows are not in the index, so a create does not query stats.
            if needs_live_baseline and len(clients) <= _SMALL_CLIENT_BATCH:
                traffic_index = {}
                known = clients_already_on_inbound(clients, by_email, by_id)
                if known:
                    await self._prefetch_zero_baselines(known)
            elif needs_live_baseline and not traffic_index:
                await self._prefetch_zero_baselines(clients)

            to_add: list[dict[str, Any]] = []
            to_edit: list[dict[str, Any]] = []
            add_meta: list[dict[str, Any]] = []
            edit_meta: list[dict[str, Any]] = []
            to_remove: list[str] = []
            remove_meta: list[dict[str, Any]] = []
            # (email, desired user, panel client, previous xray user)
            uuid_replacements: list[tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]] = []

            for raw in clients:
                if not isinstance(raw, dict):
                    failed += 1
                    errors.append({"email": "", "message": "client must be an object"})
                    continue
                try:
                    raw = preserve_pushed_identity(raw, quota_index)
                    client = apply_panel_identity(normalize_xray_client(raw), store_kind="xray")
                    stored_meta = existing_quota_for_push(quota_index, client)
                    if isinstance(stored_meta, dict):
                        for counter in ("_incoming", "_outgoing"):
                            if counter in client or stored_meta.get(counter) is None:
                                continue
                            try:
                                client[counter] = int(stored_meta.get(counter) or 0)
                            except (TypeError, ValueError):
                                continue
                    if not client.get("email"):
                        client["email"] = str(client.get("id") or uuid.uuid4())[:8]
                    email = str(client.get("email") or "").strip()
                    cid = str(client.get("id") or "").strip()
                    # ``id`` is the protocol UUID after apply_panel_identity.
                    # Match that UUID so a stale row with the same email is not
                    # treated as this client.
                    existing = by_id.get(cid) if cid else None
                    if existing is None and email:
                        existing = by_email.get(email)

                    if mode_key == "add" and existing is not None:
                        failed += 1
                        errors.append({"email": email, "message": "client already exists"})
                        continue
                    if mode_key == "update" and existing is None:
                        failed += 1
                        errors.append({"email": email, "message": "client not found"})
                        continue

                    if not record_is_enabled(client):
                        # Xray does not enforce enable=false on VLESS/VMess/Trojan
                        # (and ignores it on Shadowsocks). Leaving the user on the
                        # inbound keeps the credential working after the panel has
                        # marked the quota finished. Remove them from the data plane
                        # and keep a disabled record so list/diagnose still see them.
                        # A client that was never created stays absent.
                        client["is_enabled"] = False
                        remove_email = ""
                        if existing is not None:
                            remove_email = str(existing.get("email") or email).strip()
                        else:
                            live_row = (by_id.get(cid) if cid else None) or (by_email.get(email) if email else None)
                            if isinstance(live_row, dict):
                                remove_email = str(live_row.get("email") or email).strip()
                            else:
                                remove_email = await self._live_user_email(tag, cid, email)
                        if existing is None and not remove_email and await self._find_disabled_client(cid or email) is None:
                            # Desired state is "not in Xray". Still persist the quota
                            # document; the response must not claim the core user exists.
                            client["core_persisted"] = False
                            succeeded += 1
                            applied.append(client)
                            continue
                        await self._remember_disabled_client(inbound_id, tag, client)
                        if remove_email:
                            to_remove.append(remove_email)
                            remove_meta.append(client)
                        else:
                            client["core_persisted"] = False
                            succeeded += 1
                            applied.append(client)
                        continue

                    self._stamp_live_baseline(client, traffic_index)
                    client["is_enabled"] = True
                    native = xray_protocol_user(
                        protocol,
                        client,
                        inbound_settings=inbound.get("settings"),
                    )
                    native["enable"] = True
                    native["is_enabled"] = True
                    link_uuid = str(client.get("client_link_uuid") or client.get("id") or "").strip()
                    if link_uuid and str(protocol or "").strip().lower() in {"vless", "vmess"}:
                        # Xray's user id stays the protocol UUID. node_id is the panel key
                        # and is not written into the core.
                        native["id"] = link_uuid
                        cid = link_uuid
                    _keep_vless_flow(native, client, existing if isinstance(existing, dict) else None, inbound, protocol)
                    existing_id = str(existing.get("id") or "").strip() if isinstance(existing, dict) else ""
                    if existing is not None and cid and existing_id and existing_id != cid:
                        # users/edit keeps the previous UUID, including a stale id
                        # that is neither the Agent PK nor the link UUID.
                        previous = dict(existing) if isinstance(existing, dict) else {}
                        uuid_replacements.append((
                            str(previous.get("email") or email).strip(),
                            native,
                            client,
                            previous,
                        ))
                    elif existing is not None:
                        client["core_persisted"] = True
                        if protocol == "vless" and len(clients) == 1 and not unresolved and email:
                            # Renewals and quota changes leave the native VLESS user unchanged.
                            desired = xray_protocol_user(protocol, native)
                            if self._same_vless_user(desired, existing):
                                live_email, live_id = await self._visible_user_index(tag, [email])
                                live = live_email.get(email)
                                if live is not None and self._same_vless_user(desired, live):
                                    applied.append(self._wire_response(client, native, live_email, live_id))
                                    succeeded += 1
                                    continue
                        to_edit.append(native)
                        edit_meta.append(client)
                    else:
                        client["core_persisted"] = True
                        to_add.append(native)
                        add_meta.append(client)
                except Exception as exc:  # noqa: BLE001 — partial success per row
                    failed += 1
                    errors.append(
                        {
                            "email": str((raw or {}).get("email") or ""),
                            "message": f"{type(exc).__name__}: {exc}",
                        }
                    )

            async def _flush(
                op: str,
                rows: list[dict[str, Any]],
                meta: list[dict[str, Any]],
            ) -> tuple[int, int, list[dict[str, str]], list[dict[str, Any]]]:
                if not rows:
                    return 0, 0, [], []
                try:
                    # Do not spawn `xray -test` here. That loads the whole config
                    # and runs into the same 60s ceiling as the panel request.
                    return await self._apply_clients_bulk(
                        op,
                        tag,
                        rows,
                        meta,
                        protocol=protocol,
                        inbound_settings=inbound.get("settings"),
                    )
                except AgentError as exc:
                    if exc.status == 413 or exc.status >= 500 or exc.code == "INVALID_CREDENTIALS" or len(rows) == 1:
                        message = exc.message
                        return (
                            0,
                            len(meta),
                            [{"email": str(client.get("email") or ""), "message": message} for client in meta],
                            [],
                        )
                    mid = len(rows) // 2
                    left, right = await asyncio.gather(
                        _flush(op, rows[:mid], meta[:mid]),
                        _flush(op, rows[mid:], meta[mid:]),
                    )
                    return (
                        left[0] + right[0],
                        left[1] + right[1],
                        left[2] + right[2],
                        left[3] + right[3],
                    )
                except Exception as exc:  # noqa: BLE001
                    return (
                        0,
                        len(meta),
                        [
                            {
                                "email": str(client.get("email") or ""),
                                "message": f"{type(exc).__name__}: {exc}",
                            }
                            for client in meta
                        ],
                        [],
                    )

            removed_emails = await self._remove_live_clients(tag, to_remove, errors)
            for email, client in zip(to_remove, remove_meta):
                if email in removed_emails:
                    panel_email = str(client.get("email") or "").strip()
                    if email and email != panel_email:
                        client["_persist_email"] = email
                    succeeded += 1
                    applied.append(client)
                else:
                    failed += 1
            # One users/add and one users/edit. Overlapping them rewrites config.json twice.
            add_part = await _flush("add", to_add, add_meta)
            edit_part = await _flush("edit", to_edit, edit_meta)
            for part_ok, part_fail, part_errors, part_applied in (add_part, edit_part):
                succeeded += part_ok
                failed += part_fail
                errors.extend(part_errors)
                applied.extend(part_applied)

            for replace_email, native, client, previous in uuid_replacements:
                # users/edit and inbound merge keep the old UUID. Remove that
                # email and add the core id. Restore the previous user if the
                # add does not show up, so a failed renewal cannot drop the client.
                removed_emails = await self._remove_live_clients(tag, [replace_email], errors)
                if replace_email not in removed_emails:
                    failed += 1
                    errors.append({
                        "email": replace_email,
                        "id": str(client.get("node_id") or ""),
                        "node_id": str(client.get("node_id") or ""),
                        "client_link_uuid": str(client.get("client_link_uuid") or native.get("id") or ""),
                        "message": "Xray client UUID was not updated to client_link_uuid",
                    })
                    continue
                add_ok, add_fail, add_errors, add_applied = await _flush("add", [native], [client])
                if add_applied:
                    succeeded += add_ok
                    failed += add_fail
                    errors.extend(add_errors)
                    applied.extend(add_applied)
                    continue
                previous_user = xray_protocol_user(
                    protocol,
                    previous,
                    inbound_settings=inbound.get("settings") if isinstance(inbound.get("settings"), dict) else None,
                )
                await _flush("add", [previous_user], [client])
                failed += 1 + add_fail
                errors.extend(add_errors)
                errors.append({
                    "email": replace_email,
                    "id": str(client.get("node_id") or ""),
                    "node_id": str(client.get("node_id") or ""),
                    "client_link_uuid": str(native.get("id") or ""),
                    "message": "Xray client UUID was not updated to client_link_uuid",
                })

            wire_users: list[dict[str, Any]] = []
            drop_emails: list[str] = []
            for row in applied:
                wire = row.pop("_wire_user", None)
                persist_email = str(row.pop("_persist_email", "") or "").strip()
                email = str(row.get("email") or "").strip()
                if record_is_enabled(row) and isinstance(wire, dict):
                    wire_users.append(wire)
                else:
                    if persist_email:
                        drop_emails.append(persist_email)
                    if email and email != persist_email:
                        drop_emails.append(email)
            if wire_users or drop_emails:
                try:
                    await self._confirm_persisted_or_repair(
                        tag,
                        wire_users,
                        drop_emails,
                        protocol=protocol,
                        inbound_settings=inbound.get("settings") if isinstance(inbound.get("settings"), dict) else None,
                    )
                except AgentError as exc:
                    rejected, reject_errors = self._reject_unpersisted(applied, exc)
                    succeeded = max(0, succeeded - rejected)
                    failed += rejected
                    errors.extend(reject_errors)
                    applied = []

            await self._forget_disabled_clients([row for row in applied if record_is_enabled(row)])
            try:
                await self._save_client_quotas(applied)
            except Exception as exc:  # noqa: BLE001 — a quota miss must not look like success
                message = f"quota document was not stored: {type(exc).__name__}: {exc}"
                errors.extend(
                    {
                        "email": str(client.get("email") or ""),
                        "id": str(client.get("node_id") or ""),
                        "node_id": str(client.get("node_id") or ""),
                        "message": message,
                    }
                    for client in applied
                    if isinstance(client, dict)
                )
                failed += len(applied)
                succeeded = max(0, succeeded - len(applied))
                applied = []
            from agent.support.client_routing import save_clients
            routed_by_email = {str(raw.get("email") or ""): raw["routing"] for raw in clients if isinstance(raw, dict) and "routing" in raw}
            for row in applied:
                email = str(row.get("email") or "")
                if email in routed_by_email:
                    row["routing"] = routed_by_email[email]
            client_routing_status = await save_clients(self, tag, applied)
            self._remember_identities(applied)

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        await self.audit.record(
            "update",
            f"xray/inbound/{inbound_id}/clients/batch",
            f"mode={mode_key} succeeded={succeeded} failed={failed} ms={elapsed_ms}",
        )
        return {
            "ok": failed == 0,
            "succeeded": succeeded,
            "failed": failed,
            "errors": errors,
            "clients": [panel_client_response(row) for row in applied],
            "routing_status": client_routing_status,
            "ms": elapsed_ms,
        }

    @staticmethod
    def _same_vless_user(desired: dict[str, Any], row: dict[str, Any]) -> bool:
        current = xray_protocol_user("vless", row)
        # Xray may omit the default level from its live response.
        current.setdefault("level", 0)
        return bool(desired.get("id")) and record_is_enabled(row) and current == {
            "level": 0, **desired,
        }

    async def _resolve_remove_wire_email(
        self,
        inbound: dict[str, Any],
        key: str,
        *,
        by_email: dict[str, dict[str, Any]],
        by_id: dict[str, dict[str, Any]],
    ) -> str:
        """Map a panel node_id, email, or protocol uuid to the Xray user email."""
        key = str(key or "").strip()
        if not key:
            return ""
        row = by_email.get(key) or by_id.get(key)
        if row is not None:
            return str(row.get("email") or key).strip()
        for alias in await self._lookup_keys_for_panel_id(key):
            row = by_email.get(alias) or by_id.get(alias)
            if row is not None:
                return str(row.get("email") or alias).strip()
        index = await self._quota_index()
        meta = select_quota_meta(index, protocol_id=key, email=key)
        if meta is None:
            meta = index.get(f"n:{key}") or index.get(f"i:{key}") or index.get(f"e:{key}")
        if isinstance(meta, dict):
            email = str(meta.get("email") or "").strip()
            if email:
                return email
        remembered = self._identity_email.get(key, "")
        if remembered:
            return str(remembered).strip()
        return key

    async def batch_remove_clients(
        self,
        inbound_id: int | str,
        *,
        emails: list[str] | None = None,
        ids: list[str] | None = None,
    ) -> dict[str, Any]:
        email_keys = [str(e).strip() for e in (emails or []) if str(e).strip()]
        id_keys = [str(i).strip() for i in (ids or []) if str(i).strip()]
        if not email_keys and not id_keys:
            raise AgentError("VALIDATION_ERROR", "emails or ids required", 422)
        if len(email_keys) + len(id_keys) > _CLIENT_BATCH_MAX:
            raise AgentError(
                "PAYLOAD_TOO_LARGE",
                f"client batch limit is {_CLIENT_BATCH_MAX} per request",
                413,
            )

        inbound = await self._inbound_shell(inbound_id, include_clients=False)
        tag = str(inbound["tag"])
        started = time.perf_counter()
        errors: list[dict[str, str]] = []
        succeeded = 0
        failed = 0

        async with self._inbound_lock(tag):
            inbound = await self._inbound_shell(inbound_id)
            by_email, by_id = self._index_clients(inbound)
            protocol = self._protocol_of(inbound)
            inbound_settings = inbound.get("settings") if isinstance(inbound.get("settings"), dict) else None
            all_keys = list(dict.fromkeys([*email_keys, *id_keys]))
            wire_by_key: dict[str, str] = {}
            for key in all_keys:
                wire_by_key[key] = await self._resolve_remove_wire_email(
                    inbound,
                    key,
                    by_email=by_email,
                    by_id=by_id,
                )
            seen_wires: set[str] = set()
            remove_emails: list[str] = []
            for wire in wire_by_key.values():
                if wire and wire not in seen_wires:
                    seen_wires.add(wire)
                    remove_emails.append(wire)

            removed_live = await self._remove_live_clients(tag, remove_emails, errors) if remove_emails else set()

            forget_keys: list[str] = []
            for key in all_keys:
                wire = wire_by_key.get(key, key)
                if wire in removed_live:
                    succeeded += 1
                    forget_keys.extend([key, wire])
                    continue
                try:
                    await self.get_client_record(inbound_id, key)
                except AgentError as exc:
                    if str(exc.code or "").upper() == "CLIENT_NOT_FOUND":
                        succeeded += 1
                        forget_keys.extend([key, wire])
                        continue
                    failed += 1
                    errors.append({"email": key, "id": key, "message": exc.message})
                    continue
                failed += 1
                errors.append({
                    "email": key,
                    "id": key,
                    "message": "client is still live after delete",
                })

            drop_emails = sorted(removed_live)
            if drop_emails:
                try:
                    await self._confirm_persisted_or_repair(
                        tag,
                        [],
                        drop_emails,
                        protocol=protocol,
                        inbound_settings=inbound_settings,
                    )
                except AgentError as exc:
                    for key in all_keys:
                        wire = wire_by_key.get(key, key)
                        if wire not in removed_live:
                            continue
                        if key in forget_keys:
                            succeeded = max(0, succeeded - 1)
                            failed += 1
                            errors.append({"email": key, "id": key, "message": exc.message})
                    forget_keys = [item for item in forget_keys if item not in drop_emails]
            if forget_keys:
                from agent.support.client_routing import remove_clients
                for forgotten in forget_keys:
                    wire_email = wire_by_key.get(forgotten, forgotten)
                    await remove_clients(self, tag, [forgotten, wire_email], email=wire_email)
                # Never forget metadata for another row that failed in this batch.
                unique_forget = list(dict.fromkeys([*forget_keys, *(wire_by_key.get(key, key) for key in forget_keys)]))
                await self._forget_client_keys(unique_forget)

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        await self.audit.record(
            "delete",
            f"xray/inbound/{inbound_id}/clients/batch",
            f"succeeded={succeeded} failed={failed} ms={elapsed_ms}",
        )
        return {
            "ok": failed == 0,
            "succeeded": succeeded,
            "failed": failed,
            "errors": errors,
            "ms": elapsed_ms,
        }

    async def _live_user_email(self, tag: str, client_id: str, email: str) -> str:
        """Email of a user that is live even when inbounds/list omitted the row."""
        try:
            by_email, by_id = await self._visible_user_index(tag, [email] if email else None)
        except Exception:
            return ""
        row = by_id.get(client_id) if client_id else None
        if row is None and email:
            row = by_email.get(email)
        if not isinstance(row, dict):
            return ""
        return str(row.get("email") or email or "").strip()

    async def _remove_live_clients(
        self,
        tag: str,
        emails: list[str],
        errors: list[dict[str, str]],
        *,
        verify: bool = True,
    ) -> set[str]:
        """Drop credentials from the running inbound. Missing users are already cut."""
        unique: list[str] = []
        seen: set[str] = set()
        for email in emails:
            if email and email not in seen:
                seen.add(email)
                unique.append(email)
        if not unique:
            return set()

        removed: set[str] = set()
        try:
            await self._api_call("remove_users", tag, unique)
            removed.update(unique)
        except AgentError as exc:
            if exc.status >= 500 or exc.code == "INVALID_CREDENTIALS":
                errors.extend({"email": email, "message": exc.message} for email in unique)
                return removed
            if len(unique) == 1:
                email = unique[0]
                if _is_missing_user_error(exc):
                    removed.add(email)
                else:
                    errors.append({"email": email, "message": exc.message})
                    return removed
            else:
                return await self._remove_live_clients_individually(tag, unique, errors)
        except Exception as exc:  # noqa: BLE001
            for email in unique:
                errors.append({"email": email, "message": f"{type(exc).__name__}: {exc}"})
            return removed

        return await self._verify_removed_clients(tag, removed, unique, errors) if verify else removed

    async def _remove_live_clients_individually(self, tag, unique, errors) -> set[str]:
        removed: set[str] = set()
        async def drop_one(email: str) -> tuple[str, str | None]:
            try:
                await self._api_call("remove_users", tag, [email])
                return email, None
            except AgentError as exc:
                if _is_missing_user_error(exc):
                    return email, None
                return email, exc.message
            except Exception as exc:  # noqa: BLE001
                return email, f"{type(exc).__name__}: {exc}"

        outcomes = await bounded_gather(
            [lambda email=email: drop_one(email) for email in unique],
            limit=_CLIENT_PARALLELISM,
        )
        for outcome in outcomes:
            if not isinstance(outcome, tuple):
                continue
            email, message = outcome
            if message is None:
                removed.add(email)
            else:
                errors.append({"email": email, "message": message})
        return await self._verify_removed_clients(tag, removed, unique, errors)

    async def _verify_removed_clients(self, tag, removed, unique, errors) -> set[str]:
        # users/remove can report success and leave the credential in place.
        # A disable that did not actually drop the user must fail so the panel retries.
        try:
            by_email, _by_id = await self._visible_user_index(tag, unique)
        except Exception as exc:
            message = exc.message if isinstance(exc, AgentError) else str(exc)
            errors.extend({"email": email, "message": message} for email in removed)
            return set()
        still = {email for email in removed if email in by_email}
        for email in still:
            errors.append({
                "email": email,
                "message": "client is still on the live inbound after disable",
            })
        return removed - still

    async def _save_client_quotas(self, clients: list[dict[str, Any]]) -> None:
        puts: list[tuple[str, dict[str, Any]]] = []
        deletes: list[str] = []
        for client in clients:
            if not isinstance(client, dict):
                continue
            meta = quota_meta_from_client(client)
            doc_id = str(meta.get("node_id") or meta.get("id") or "").strip()
            if not doc_id:
                continue
            puts.append((doc_id, meta))
            for alias in (
                str(meta.get("email") or "").strip(),
                str(meta.get("client_link_uuid") or "").strip(),
            ):
                if alias and alias != doc_id:
                    deletes.append(alias)
        if not puts and not deletes:
            return
        cached = self._quota_index_cache
        self._quota_cache_revision += 1
        revision = self._quota_cache_revision
        self._quota_index_cache = None
        try:
            committed = await self.store.write_docs(self.key, _QUOTA_KIND, puts, deletes)
        except BaseException:
            self._quota_cache_revision += 1
            self._quota_index_cache = None
            raise
        unchanged = revision == self._quota_cache_revision
        self._quota_cache_revision += 1
        self._quota_index_cache = None
        # A normal single-client write must not force the next request to load
        # every quota again. Keep the original TTL so external worker changes
        # are still picked up, and never publish across a concurrent mutation.
        if cached is not None and unchanged and isinstance(committed, dict):
            index = dict(cached[1])
            for key in [doc_id for doc_id, _ in puts] + deletes:
                previous = index.get(f"n:{key}") or index.get(f"i:{key}")
                if previous is not None and str(previous.get("node_id") or previous.get("id") or "") == key:
                    for alias in self._quota_aliases(previous):
                        if index.get(alias) is previous:
                            index.pop(alias, None)
            for row in committed.values():
                for alias in self._quota_aliases(row):
                    index[alias] = row
            self._quota_index_cache = (cached[0], index)

    def _stamp_disabled_client(self, client: dict[str, Any]) -> dict[str, Any]:
        row = normalize_xray_client(client)
        row["is_enabled"] = False
        if not str(row.get("disabled_reason") or "").strip():
            mark_panel_disabled(row)
        return row

    async def _remember_disabled_client(self, inbound_id: int | str, tag: str, client: dict[str, Any]) -> None:
        row = self._stamp_disabled_client(client)
        doc_id = str(row.get("id") or row.get("email") or "").strip()
        if not doc_id:
            return
        row["inbound_id"] = str(inbound_id)
        row["inbound_tag"] = str(tag or "")
        await self.store.put_doc(self.key, _DISABLED_KIND, doc_id, row)
        email = str(row.get("email") or "").strip()
        if email and email != doc_id:
            await self.store.delete_doc(self.key, _DISABLED_KIND, email)

    async def _disabled_docs(self) -> list[dict[str, Any]]:
        try:
            rows = await self.store.list_docs(self.key, _DISABLED_KIND)
        except Exception:
            return []
        return [row for row in rows if isinstance(row, dict)]

    async def _find_disabled_client(self, client_key: str) -> dict[str, Any] | None:
        key = str(client_key or "").strip()
        if not key:
            return None
        ids = await self.store.find_client_document_ids(self.key, _DISABLED_KIND, [key])
        for doc_id in ids:
            row = await self.store.get_doc(self.key, _DISABLED_KIND, doc_id)
            if not isinstance(row, dict):
                continue
            cid = str(row.get("id") or "").strip()
            email = str(row.get("email") or "").strip()
            if key == cid or key == email:
                found = normalize_xray_client(row)
                found["is_enabled"] = False
                if row.get("disabled_reason"):
                    found["disabled_reason"] = row.get("disabled_reason")
                if row.get("disabled_at"):
                    found["disabled_at"] = row.get("disabled_at")
                if isinstance(row.get("disabled_detail"), dict):
                    found["disabled_detail"] = row.get("disabled_detail")
                return found
        return None

    async def _forget_disabled_clients(self, clients: list[dict[str, Any]]) -> None:
        keys: list[str] = []
        for client in clients:
            if not isinstance(client, dict):
                continue
            cid = str(client.get("id") or "").strip()
            email = str(client.get("email") or "").strip()
            password = str(client.get("password") or "").strip()
            if cid:
                keys.append(cid)
            if email:
                keys.append(email)
            if password:
                keys.append(password)
        await self._forget_disabled_keys(keys)

    async def _forget_disabled_keys(self, keys: list[str]) -> None:
        wanted = {str(key).strip() for key in keys if str(key).strip()}
        if not wanted:
            return
        doc_ids = await self.store.find_client_document_ids(self.key, _DISABLED_KIND, list(wanted), password_alias=True)
        if doc_ids:
            await self.store.write_docs(self.key, _DISABLED_KIND, [], list(doc_ids))

    async def present_inbounds(self, inbounds: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Show quota-disabled clients that were removed from live Xray."""
        docs = await self._disabled_docs()
        if not docs:
            return inbounds
        for inbound in inbounds:
            if not isinstance(inbound, dict):
                continue
            inbound_id = str(inbound.get("id") or "")
            tag = str(inbound.get("tag") or "")
            settings = inbound.setdefault("settings", {})
            clients = list(settings.get("clients") or [])
            seen: set[str] = set()
            for client in clients:
                if not isinstance(client, dict):
                    continue
                cid = str(client.get("id") or "").strip()
                email = str(client.get("email") or "").strip()
                if cid:
                    seen.add(cid)
                if email:
                    seen.add(email)
            for row in docs:
                doc_inbound = str(row.get("inbound_id") or "")
                doc_tag = str(row.get("inbound_tag") or "")
                if not ((inbound_id and doc_inbound == inbound_id) or (tag and doc_tag == tag)):
                    continue
                cid = str(row.get("id") or "").strip()
                email = str(row.get("email") or "").strip()
                if (cid and cid in seen) or (email and email in seen):
                    continue
                clients.append(await self._find_disabled_client(cid or email) or normalize_xray_client(row))
                if cid:
                    seen.add(cid)
                if email:
                    seen.add(email)
            settings["clients"] = clients
        return inbounds

    async def _user_traffic_index(self) -> dict[str, dict[str, int]]:
        api = await self._api()
        query = getattr(api, "stats_query_grouped", None)
        if not callable(query):
            return {}
        try:
            groups = await maybe_await(query("user>>>", "user"))
        except Exception:
            return {}
        if not isinstance(groups, dict):
            return {}
        users = groups.get("user") or {}
        return dict(users) if isinstance(users, dict) else {}

    @staticmethod
    def _stamp_live_baseline(client: dict[str, Any], index: dict[str, dict[str, int]]) -> None:
        """Copy live counters onto a zero baseline without a per-client stats query."""
        if int(client.get("_incoming") or 0) != 0 or int(client.get("_outgoing") or 0) != 0:
            return
        email = str(client.get("email") or "").strip()
        cid = str(client.get("id") or "").strip()
        traffic = index.get(email) if email else None
        if not isinstance(traffic, dict) and cid:
            traffic = index.get(cid)
        if not isinstance(traffic, dict):
            return
        live_in = int(traffic.get("downlink") or 0)
        live_out = int(traffic.get("uplink") or 0)
        if live_in <= 0 and live_out <= 0:
            return
        client["_incoming"] = live_in
        client["_outgoing"] = live_out

    async def _prefetch_zero_baselines(self, clients: list[dict[str, Any]]) -> None:
        """Parallel per-user stats only when the grouped traffic index is unavailable."""
        pending = [
            raw
            for raw in clients
            if isinstance(raw, dict)
            and record_is_enabled(raw)
            and int(raw.get("_incoming") or 0) == 0
            and int(raw.get("_outgoing") or 0) == 0
        ]
        if not pending:
            return

        async def fill(raw: dict[str, Any]) -> None:
            client = normalize_xray_client(raw)
            await self._raise_zero_baseline_to_live(client)
            raw["_incoming"] = int(client.get("_incoming") or 0)
            raw["_outgoing"] = int(client.get("_outgoing") or 0)

        await bounded_gather(
            [lambda raw=raw: fill(raw) for raw in pending],
            limit=_CLIENT_PARALLELISM,
        )

    async def _raise_zero_baseline_to_live(self, client: dict[str, Any]) -> None:
        """A renewed client is pushed with a zero baseline while Xray still has old counters.

        Leaving that gap makes the quota enforcer treat history as new usage and cut the
        client again immediately after volume renewal.
        """
        if int(client.get("_incoming") or 0) != 0 or int(client.get("_outgoing") or 0) != 0:
            return
        email = str(client.get("email") or "").strip()
        cid = str(client.get("id") or "").strip()
        live_in, live_out = await self._live_counters_for(email, cid)
        if live_in <= 0 and live_out <= 0:
            return
        client["_incoming"] = live_in
        client["_outgoing"] = live_out

    async def _forget_client_quotas(self, keys: list[str]) -> None:
        wanted = {str(key).strip() for key in keys if str(key).strip()}
        if not wanted:
            return
        self._quota_cache_revision += 1
        self._quota_index_cache = None
        try:
            for row in await self.store.list_docs(self.key, _QUOTA_KIND):
                if not isinstance(row, dict):
                    continue
                cid = str(row.get("id") or "").strip()
                email = str(row.get("email") or "").strip()
                legacy_agent_id = str(row.get("agent_id") or "").strip()
                panel_node_id = str(row.get("node_id") or "").strip()
                doc_id = panel_node_id or cid or legacy_agent_id or email
                if doc_id and wanted.intersection({cid, email, legacy_agent_id, panel_node_id, doc_id}):
                    # delete_doc applies the caller's ownership check. This
                    # cleanup can match legacy aliases owned by another token.
                    await self.store.delete_doc(self.key, _QUOTA_KIND, doc_id)
        finally:
            self._quota_cache_revision += 1
            self._quota_index_cache = None

    @staticmethod
    def _quota_aliases(row: dict[str, Any]) -> list[str]:
        return [
            f"{prefix}:{value}"
            for field, prefix in (("id", "i"), ("email", "e"), ("agent_id", "a"),
                                  ("node_id", "n"), ("client_link_uuid", "l"))
            if (value := str(row.get(field) or "").strip())
        ]

    async def _quota_index(self) -> dict[str, dict[str, Any]]:
        cached = self._quota_index_cache
        now = time.monotonic()
        if cached is not None and now - cached[0] < _QUOTA_INDEX_TTL:
            return cached[1]
        index: dict[str, dict[str, Any]] = {}
        revision = self._quota_cache_revision
        try:
            rows = await self.store.list_docs(self.key, _QUOTA_KIND)
        except Exception:
            return index
        for row in rows:
            if not isinstance(row, dict):
                continue
            for alias in self._quota_aliases(row):
                index[alias] = row
        if revision == self._quota_cache_revision:
            self._quota_index_cache = (now, index)
        return index

    async def _with_stored_quota(self, client: dict[str, Any], *, include_flags: bool) -> dict[str, Any]:
        index = await self._quota_index()
        cid = str(client.get("id") or "").strip()
        email = str(client.get("email") or "").strip()
        agent_id = str(client.get("agent_id") or "").strip()
        panel_node_id = str(client.get("node_id") or "").strip()
        meta = select_quota_meta(index, protocol_id=cid, email=email)
        if meta is None and panel_node_id:
            meta = index.get(f"n:{panel_node_id}")
        if meta is None and agent_id:
            meta = index.get(f"a:{agent_id}") or index.get(f"i:{agent_id}")
        if meta:
            apply_quota_meta(client, meta, include_flags=include_flags)
            publish_document_identity(client, meta, protocol_id=cid, email=email)
        return client

    async def _overlay_quota(self, inbounds: list[dict[str, Any]], *, include_flags: bool) -> None:
        index = await self._quota_index()
        if not index:
            return
        for inbound in inbounds:
            for client in self._clients_of(inbound):
                cid = str(client.get("id") or "").strip()
                email = str(client.get("email") or "").strip()
                meta = select_quota_meta(index, protocol_id=cid, email=email)
                if meta:
                    apply_quota_meta(client, meta, include_flags=include_flags)
                    publish_document_identity(client, meta, protocol_id=cid, email=email)

    async def _ensure_shadowsocks_method(self, inbound: dict[str, Any]) -> dict[str, Any]:
        """Repair blank Shadowsocks cipher keys left by legacy broken inbounds."""
        from agent.support import repair_shadowsocks_settings

        if self._protocol_of(inbound) not in {"shadowsocks", "ss"}:
            return inbound

        settings = inbound.setdefault("settings", {})
        if not repair_shadowsocks_settings(settings):
            return inbound

        settings.setdefault("network", "tcp,udp")
        api_payload = self._wire_inbound(inbound)
        await self._validate_config_mutation(
            lambda cfg: self._replace_inbound_in_config(cfg, api_payload),
            inbound=api_payload,
        )
        await self._api_call("edit_inbounds", [api_payload], preserve_clients=True)
        inbound_id = inbound.get("id") or self.id_from_tag(str(inbound.get("tag") or ""))
        if inbound_id is None:
            return inbound
        return await self.get_inbound(inbound_id)

    async def update_client(self, inbound_id: int | str, client_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        # The route key is the panel node_id. Quota records expand it to the
        # protocol UUID used by this core.
        inbound = await self._inbound_shell(inbound_id)
        current = self._find_client(inbound, client_key)
        payload_email = ""
        try:
            payload_email = str((payload or {}).get("email") or "").strip()
        except Exception:
            payload_email = ""
        if current is None and payload_email and payload_email != str(client_key or "").strip():
            current = self._find_client(inbound, payload_email)
        if current is None:
            for alias in await self._lookup_keys_for_panel_id(str(client_key or "")):
                current = self._find_client(inbound, alias)
                if current is not None:
                    break
        if current is None:
            meta = await self.store.get_doc(self.key, _QUOTA_KIND, str(client_key)) or {}
            probe = payload_email or str(meta.get("email") or self._identity_email.get(str(client_key)) or client_key)
            live = await self._find_live_user(str(inbound["tag"]), probe)
            if live is not None:
                current = normalize_xray_client(live)
        if current is not None:
            meta = await self.store.get_doc(self.key, _QUOTA_KIND, str(client_key))
            if isinstance(meta, dict):
                apply_quota_meta(current, meta, include_flags=True)
                publish_document_identity(current, meta, protocol_id=str(current.get("id") or ""),
                                          email=str(current.get("email") or ""))
            else:
                current = await self._with_stored_quota(current, include_flags=True)
        if current is None:
            merged = apply_panel_identity(normalize_xray_client(payload), store_kind="xray")
            if not str(merged.get("agent_id") or "").strip():
                merged["agent_id"] = str(client_key)
            if not merged.get("email"):
                merged["email"] = payload_email or client_key
            mode = "upsert"
        else:
            merged = apply_panel_identity(
                normalize_xray_client({**current, **payload}),
                store_kind="xray",
            )
            # node_id stays the panel primary key. The protocol UUID is id /
            # client_link_uuid and is what Xray keeps.
            if not str(merged.get("agent_id") or "").strip():
                merged["agent_id"] = str(client_key)
            if not str(merged.get("email") or "").strip():
                merged["email"] = payload_email or str(current.get("email") or client_key)
            mode = "update"
        result = await self.batch_clients(inbound_id, [merged], mode=mode)
        if result.get("failed"):
            errors = result.get("errors") or []
            message = errors[0].get("message") if errors else "client update failed"
            raise AgentError("VALIDATION_ERROR", str(message), 422)
        rows = result.get("clients") or []
        return rows[0] if rows else merged

    async def _disk_email(self, inbound_id: int | str, tag: str, client_key: str) -> str:
        """Email for this client in config.json when the live list missed the row."""
        key = str(client_key or "").strip()
        if not key:
            return ""
        try:
            config = await self._cached_config()
        except AgentError:
            return ""
        inbound = self._indexed_inbound(config, inbound_id, tag)
        if inbound is not None:
            for row in xray_client_rows(inbound):
                cid = str(row.get("id") or "").strip()
                email = str(row.get("email") or "").strip()
                if key == cid or key == email:
                    return email or key
        return ""

    async def _release_emails_from_other_inbounds(
        self,
        emails: list[str],
        keep_tag: str,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Remove these emails from every inbound except keep_tag.

        One local config read. remove_users runs only for tags that still have
        a matching row, so a normal upsert does not walk the live API.
        """
        if config is None:
            try:
                plan = await self._emails_on_other_inbounds(emails, keep_tag)
            except AgentError:
                return
        else:
            plan = emails_on_other_inbounds(config, set(emails), keep_tag)
        if scope_is_enforced(self.key):
            scopes = await self.store.resource_scope_map(self.key, "inbound")
            plan = {tag: rows for tag, rows in plan.items() if scopes.get(tag, DEFAULT_SCOPE) == current_scope()}

        async def drop(tag: str, found: list[str]) -> None:
            for offset in range(0, len(found), _CLIENT_BATCH_MAX):
                chunk = found[offset : offset + _CLIENT_BATCH_MAX]
                try:
                    await self._api_call("remove_users", tag, chunk)
                except AgentError as exc:
                    message = str(exc.message or "").lower()
                    if int(exc.status or 0) == 404 or "not found" in message:
                        continue
                    raise

        await gather_independent(*(drop(tag, found) for tag, found in plan.items()))

    async def delete_client(self, inbound_id: int | str, client_key: str, routing: dict | None = None) -> bool:
        async with self._inbound_lock(self.inbound_tag(inbound_id)):
            inbound = await self._inbound_shell(inbound_id, include_clients=False)
            return await self._delete_client_locked(inbound_id, client_key, inbound, routing)

    async def _delete_client_locked(self, inbound_id, client_key, inbound, routing=None) -> bool:
        key = str(client_key or "").strip()
        if not key:
            raise AgentError("VALIDATION_ERROR", "client key is required", 422)

        try:
            tag, email = await self._locate_disk_client(inbound_id, key)
        except AgentError:
            tag, email = "", ""
        removed = False
        if not email:
            meta = await self.store.get_doc(self.key, _QUOTA_KIND, key)
            if isinstance(meta, dict):
                email = str(meta.get("email") or "").strip()
                tag = str(inbound["tag"])
        if not email:
            from agent.support.client_routing import ClientRoutingState
            state = ClientRoutingState(self.settings.data_dir)
            saved = await asyncio.to_thread(state.lookup, current_scope(), key)
            if saved.get("inbound") == str(inbound["tag"]):
                email = str(saved.get("email") or "")
                tag = str(inbound["tag"])
        if not email:
            # Panel sends the email as the path key. A UUID remembered from
            # the upsert maps to that email without listing the inbound.
            tag = self.inbound_tag(inbound_id)
            remembered = self._identity_email.get(key, "")
            if remembered and remembered != key:
                email = remembered
        if not email:
            tag = tag or self.inbound_tag(inbound_id)
            try:
                await self._api_call("remove_users", tag, [key])
                email = key
                removed = True
            except AgentError as exc:
                if _is_inbound_missing_error(exc) or not _is_missing_user_error(exc):
                    raise
                email = await self._client_email_from_users(tag, key)
                if not email or email == key:
                    raise AgentError("CLIENT_NOT_FOUND", f"Client [{key}] not found", 404) from exc
        drop_errors: list[dict[str, str]] = []
        if not removed:
            removed_live = await self._remove_live_clients(tag, [email], drop_errors, verify=False)
            if email not in removed_live:
                detail = drop_errors[0]["message"] if drop_errors else "client is still live after delete"
                raise AgentError("DELETE_INCOMPLETE", detail, 503)

        protocol = self._protocol_of(inbound)
        settings = inbound.get("settings") if isinstance(inbound.get("settings"), dict) else None
        if removed:
            await self._confirm_persisted_or_repair(tag, [], [email], protocol=protocol, inbound_settings=settings)
        else:
            live, persisted = await gather_independent(
                self._verify_removed_clients(tag, {email}, [email], drop_errors),
                self._confirm_httpapi_persisted(tag, [], [email], log_failure=False),
                return_exceptions=True,
            )
            if live != {email}:
                detail = drop_errors[0]["message"] if drop_errors else "client is still live after delete"
                raise AgentError("DELETE_INCOMPLETE", detail, 503)
            if isinstance(persisted, AgentError):
                await self._commit_clients_to_inbound(
                    tag, [], protocol=protocol,
                    inbound_settings=settings,
                    drop_emails=[email],
                )
                await self._confirm_httpapi_persisted(tag, [], [email])
            elif isinstance(persisted, BaseException):
                raise persisted
        from agent.support.client_routing import remove_clients
        deleted_ids = await self._forget_client_keys([key, email], ("delete", f"xray/inbound/{inbound_id}/clients/{key}", email))
        await remove_clients(self, tag, [*deleted_ids, key, email], email=email, routing=routing)
        await self._release_emails_from_other_inbounds([email], tag)
        return True

    async def _emails_on_other_inbounds(self, emails: list[str], keep_tag: str) -> dict[str, list[str]]:
        config = await self._cached_config()
        return emails_on_other_inbounds(config, set(emails), keep_tag)

    async def _locate_disk_client(self, inbound_id: int | str, client_key: str) -> tuple[str, str]:
        config = await self._cached_config()
        return self._client_email_in_config(config, inbound_id, client_key)

    def _client_email_in_config(
        self,
        config: dict[str, Any] | None,
        inbound_id: int | str,
        client_key: str,
    ) -> tuple[str, str]:
        if not isinstance(config, dict):
            return "", ""
        wanted_tag = self.inbound_tag(inbound_id)
        inbound = self._indexed_inbound(config, inbound_id, wanted_tag)
        if inbound is not None:
            tag = str(inbound.get("tag") or "").strip() or wanted_tag
            for row in xray_client_rows(inbound):
                if self._row_matches_key(row, client_key):
                    return tag, str(row.get("email") or "").strip() or client_key
        return "", ""

    async def _client_email_from_users(self, tag: str, client_key: str) -> str:
        try:
            users = await self._api_call("list_users", tag, client_key)
        except AgentError:
            users = []
        for row in users:
            if not isinstance(row, dict) or not self._row_matches_key(row, client_key):
                continue
            email = str(row.get("email") or "").strip()
            return email or client_key
        remembered = self._identity_email.get(client_key, "")
        if remembered and remembered != client_key:
            return remembered
        return ""

    async def _forget_client_keys(self, keys: list[str], audit: tuple[str, str, str] | None = None) -> list[str]:
        self._quota_cache_revision += 1
        self._quota_index_cache = None
        try:
            return await self.store.delete_client_documents(self.key, keys, audit)
        finally:
            self._quota_cache_revision += 1
            self._quota_index_cache = None

    async def reset_client_traffic(self, inbound_id: int | str, client_key: str) -> dict[str, Any]:
        inbound = await self.get_inbound(inbound_id)
        current = self._find_client(inbound, client_key)
        if current is None:
            raise AgentError("CLIENT_NOT_FOUND", f"Client [{client_key}] not found", 404)
        email = str(current.get("email") or client_key)
        await self._api_call("reset_user_traffic", email)
        await self.audit.record("reset_traffic", f"xray/client/{client_key}")
        return current

    async def client_ips(self, email: str) -> list[str]:
        # Xray reports currently-online IPs, not an accumulating log.
        # Do not hide live addresses after a "clear" — the bot needs them for device lists.
        stats_email = await self._stats_email(email)
        if stats_email == "":
            return []
        return await self._api_call("online_ips", stats_email)

    async def client_ip_last_seen(self, email: str) -> dict[str, Any]:
        """``{ip: lastSeen}`` for sessions Xray still considers online."""
        stats_email = await self._stats_email(email)
        if stats_email == "":
            return {}
        return await self._api_call("online_ip_last_seen", stats_email)

    async def _stats_email(self, key: str) -> str:
        """Email argument for Xray online/iplist. Never the protocol UUID."""
        wanted = str(key or "").strip()
        if wanted == "":
            return ""
        if not _UUID_RE.match(wanted):
            return wanted
        remembered = self._identity_email.get(wanted, "")
        if remembered and remembered != wanted:
            return remembered
        email = resolve_xray_stats_email(wanted, await self._config_clients())
        if email:
            if email != wanted:
                self._identity_email[wanted] = email
            return email
        return ""

    async def _config_clients(self) -> list[dict[str, Any]]:
        try:
            config = await self._cached_config()
        except Exception:
            return []
        rows: list[dict[str, Any]] = []
        for inbound in config.get("inbounds") or []:
            if isinstance(inbound, dict):
                rows.extend(client for client in self._clients_of(inbound) if isinstance(client, dict))
        return rows

    def clear_client_ips(self, email: str) -> bool:
        return True

    async def backup(self) -> dict[str, Any]:
        inbounds, outbounds, rules = await gather_independent(
            self.list_inbounds(),
            self._api_call("list_outbounds"),
            self._api_call("list_rules"),
        )
        return {
            "inbounds": await self.visible_inbounds(inbounds),
            "outbounds": outbounds,
            "rules": rules,
        }

    async def restore(self, payload: dict[str, Any]) -> bool:
        desired = list(payload.get("inbounds") or [])
        existing = await self.visible_inbounds(await self.list_inbounds())
        if existing:
            await self._api_call("remove_inbounds", [str(i.get("tag")) for i in existing if i.get("tag")])
            for row in existing:
                await self.store.delete_resource_scope("xray", "inbound", str(row.get("tag") or ""))
        cleaned = []
        for row in desired:
            item = deepcopy(row)
            item.pop("id", None)
            settings = item.setdefault("settings", {})
            settings["clients"] = [normalize_xray_client(c) for c in settings.get("clients") or []]
            cleaned.append(self._wire_inbound(item))
        if cleaned:
            await self._api_call("add_inbounds", cleaned)
            for row in cleaned:
                await self.store.bind_resource_scope("xray", "inbound", str(row.get("tag") or ""))
        if payload.get("outbounds"):
            try:
                await self._api_call("add_outbounds", list(payload["outbounds"]))
            except AgentError:
                pass
        if payload.get("rules"):
            try:
                await self._api_call("add_rules", list(payload["rules"]))
            except AgentError:
                pass
        await self.audit.record("restore", "xray")
        return True

    async def import_config(self, config: dict[str, Any], path: str | None = None) -> dict[str, Any]:
        binary = self._binary()
        if binary:
            await validate_xray_config(binary, config)
        foreign = await self._foreign_inbounds()
        result = await self._api_call("import_config", config, path=path)
        if foreign:
            latest = await self.read_config()
            tags = {str(row.get("tag") or "") for row in foreign}
            latest["inbounds"] = [
                row
                for row in latest.get("inbounds") or []
                if isinstance(row, dict) and str(row.get("tag") or "") not in tags
            ] + foreign
            await self.apply_config(latest)
        await self.audit.record("import", "xray/config")
        return result

    async def _foreign_inbounds(self) -> list[dict[str, Any]]:
        if not scope_is_enforced("xray"):
            return []
        try:
            current = await self.read_config()
        except AgentError:
            return []
        scopes = await self.store.resource_scope_map("xray", "inbound")
        owner = current_scope()
        return [
            row
            for row in current.get("inbounds") or []
            if isinstance(row, dict) and scopes.get(str(row.get("tag") or ""), DEFAULT_SCOPE) != owner
        ]

    async def x25519(self) -> dict[str, str]:
        binary = self._binary()
        if not binary:
            raise AgentError("UNSUPPORTED_CAPABILITY", "xray binary not found for x25519", 400)
        try:
            result = await run([binary, "x25519"], timeout=10, check=False)
            keys: dict[str, str] = {}
            for line in (result.stdout or "").strip().splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    keys[k.strip().lower()] = v.strip()
            if keys:
                return keys
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        raise AgentError("UNSUPPORTED_CAPABILITY", "x25519 generation failed", 400)

    async def read_config(self) -> dict[str, Any]:
        """Private copy of the whole file. Hot paths must not use this."""
        return deepcopy(await self._cached_config())

    async def _cached_config(self) -> dict[str, Any]:
        """Parsed config.json. Callers may read it and must not mutate it."""
        path = Path(self.settings.xray.config)
        path_str = str(path)
        try:
            file_stat = await aiofiles.os.stat(path_str)
            if not stat.S_ISREG(file_stat.st_mode):
                raise FileNotFoundError(path_str)
        except FileNotFoundError as exc:
            self._invalidate_config_cache()
            raise AgentError("CONFIG_NOT_FOUND", f"Xray config not found: {path}", 404) from exc
        except OSError as exc:
            raise AgentError("VALIDATION_ERROR", f"Invalid Xray config JSON: {exc}", 422) from exc
        key = (path_str, file_stat.st_mtime_ns, file_stat.st_size, file_stat.st_ctime_ns, file_stat.st_ino)
        with self._config_lock:
            cached = self._config_cache
            if cached is not None and cached[:-1] == key:
                return cached[-1]
        try:
            raw = await aiofs.read_text(path)
            data = await decode_json(raw)
        except (OSError, json.JSONDecodeError) as exc:
            raise AgentError("VALIDATION_ERROR", f"Invalid Xray config JSON: {exc}", 422) from exc
        if not isinstance(data, dict):
            raise AgentError("VALIDATION_ERROR", "Xray config must be a JSON object", 422)
        with self._config_lock:
            self._config_cache = (*key, data)
        return data

    def _invalidate_config_cache(self) -> None:
        with self._config_lock:
            self._config_cache = None
            self._inbound_index_config = None
            self._inbounds_by_tag.clear()
            self._inbounds_by_id.clear()
            self._usage_identity_cache = None
            self._empty_panel_quota_scan = None

    def _shell_from_row(self, row: dict[str, Any]) -> dict[str, Any]:
        """Inbound fields without copying every client object."""
        settings = row.get("settings") if isinstance(row.get("settings"), dict) else {}
        raw_clients = settings.get("clients") or settings.get("users") or []
        count = len(raw_clients) if isinstance(raw_clients, list) else 0
        inbound: dict[str, Any] = {}
        for key, value in row.items():
            if key == "settings":
                continue
            inbound[key] = deepcopy(value) if isinstance(value, (dict, list)) else value
        slim: dict[str, Any] = {}
        for key, value in settings.items():
            if key in {"clients", "users"}:
                continue
            slim[key] = deepcopy(value) if isinstance(value, (dict, list)) else value
        slim["clients"] = []
        slim["users"] = []
        inbound["settings"] = slim
        inbound["clients_count"] = count
        tag = str(inbound.get("tag") or "")
        inbound_id = self.id_from_tag(tag)
        if inbound_id is not None:
            inbound["id"] = inbound_id
        elif "id" not in inbound:
            inbound["id"] = tag
        return inbound

    async def _read_config(self) -> dict[str, Any]:
        return await self.read_config()

    async def dumped_config(self) -> dict[str, Any]:
        return redact_secrets(await self.read_config())

    async def _keep_foreign_inbounds(self, payload: dict[str, Any], current: dict[str, Any]) -> None:
        """A token may replace its own inbounds. The other token's inbounds stay on disk."""
        if not scope_is_enforced("xray"):
            return
        scopes = await self.store.resource_scope_map("xray", "inbound")
        owner = current_scope()
        foreign: list[dict[str, Any]] = []
        foreign_tags: set[str] = set()
        for row in current.get("inbounds") or []:
            if not isinstance(row, dict):
                continue
            tag = str(row.get("tag") or "")
            if scopes.get(tag, DEFAULT_SCOPE) == owner:
                continue
            foreign.append(row)
            if tag:
                foreign_tags.add(tag)
        kept = [
            row
            for row in payload.get("inbounds") or []
            if isinstance(row, dict) and str(row.get("tag") or "") not in foreign_tags
        ]
        payload["inbounds"] = kept + foreign

    async def apply_config(self, config: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(config, dict) or not config:
            raise AgentError("VALIDATION_ERROR", "Xray config must be a non-empty object", 422)

        path = Path(self.settings.xray.config)
        current: dict[str, Any] = {}
        if await aiofiles.os.path.isfile(str(path)):
            try:
                current = await self.read_config()
            except AgentError:
                current = {}
        payload = restore_redacted_secrets(config, current)
        if not isinstance(payload, dict):
            raise AgentError("VALIDATION_ERROR", "Xray config must be a JSON object", 422)

        # Panel/API dumps can omit critical top-level keys. Keep disk values when omitted.
        for key in ("api", "httpapi", "inbounds", "outbounds", "routing"):
            if key not in config and key in current:
                payload[key] = current[key]

        from agent.support.config_validate import normalize_xray_config_shapes
        from agent.xray_service import ensure_traffic_stats_in_config

        normalize_xray_config_shapes(payload)
        ensure_traffic_stats_in_config(payload)
        await self._keep_foreign_inbounds(payload, current)

        binary = self._binary()
        if binary:
            await validate_xray_config(binary, payload)

        serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        await aiofs.atomic_write(path, serialized)
        self._invalidate_config_cache()

        try:
            result = await self._api_call("import_config", payload, path=str(path))
        except AgentError:
            from agent.xray_service import ensure_xray_running

            xray = self.settings.xray
            # Prefer keep-alive: if the unit is already up, do not restart (drops connections).
            # When down, start loads the config we just wrote to disk.
            if await service_is_active(_XRAY_UNIT):
                raise
            result = await ensure_xray_running(
                binary=xray.binary,
                config_path=xray.config,
                api_base=xray.api_base,
                username=xray.username,
                password=xray.password,
            )
            result = {
                "ok": True,
                "started": True,
                "import": "skipped_loaded_on_start",
                "service": result,
            }
        await self.audit.record("update", "xray/config")
        return result if isinstance(result, dict) else {"ok": True}

    async def restore_config_parts(
        self, outbounds: list[dict[str, Any]], sections: dict[str, Any],
    ) -> dict[str, Any]:
        """Restore tagged outbounds and managed settings in one config apply."""
        replacements = {}
        for outbound in outbounds:
            tag = str(outbound.get("tag") or "").strip() if isinstance(outbound, dict) else ""
            if not tag:
                raise AgentError("VALIDATION_ERROR", "Outbound tag is required", 422)
            replacements[tag] = {**outbound, "tag": tag}

        config = await self.read_config()
        if replacements:
            merged = []
            remaining = dict(replacements)
            for outbound in config.get("outbounds") or []:
                tag = str(outbound.get("tag") or "") if isinstance(outbound, dict) else ""
                merged.append(remaining.pop(tag, outbound))
            config["outbounds"] = merged + list(remaining.values())

        for section, value in sections.items():
            self._set_config_section(config, section, value)

        result = await self.apply_config(config)
        if replacements:
            await self._ensure_outbound_binds(list(replacements.values()))
        return result

    async def replace_section(self, section: str, value: Any) -> dict[str, Any]:
        config = await self.read_config()
        self._set_config_section(config, section, value)
        return await self.apply_config(config)

    @staticmethod
    def _set_config_section(config: dict[str, Any], section: str, value: Any) -> None:
        name = str(section or "").strip()
        if name not in MANAGED_SECTIONS:
            raise AgentError("VALIDATION_ERROR", f"Unsupported Xray section [{name}]", 422)
        if value is None:
            config.pop(name, None)
        elif name == "stats":
            # Empty object enables the Stats module; never treat {} / [] as "delete".
            config["stats"] = value if isinstance(value, dict) else {}
        elif value in ({}, []):
            config.pop(name, None)
        elif name == "routing" and isinstance(value, dict):
            current = dict(config.get("routing") or {})
            keep_rules = "rules" not in value
            rules = current.get("rules")
            current.update(value)
            if keep_rules and rules is not None:
                current["rules"] = rules
            config["routing"] = current
        else:
            config[name] = value

    async def console(self) -> dict[str, Any]:
        config: dict[str, Any] = {}
        config_error: str | None = None
        try:
            config = await self.read_config()
        except AgentError as exc:
            config_error = exc.message

        outbounds: list[dict[str, Any]] = list(config.get("outbounds") or [])
        rules: list[dict[str, Any]] = list((config.get("routing") or {}).get("rules") or [])
        api_ok = False
        api_error: str | None = None
        try:
            outbounds, rules = await gather_independent(
                self.list_outbounds(),
                self.list_rules(),
            )
            api_ok = True
        except AgentError as exc:
            api_error = exc.message

        inbound_tags = [str(row.get("tag")) for row in (config.get("inbounds") or []) if row.get("tag")]
        outbound_tags = [str(row.get("tag")) for row in outbounds if isinstance(row, dict) and row.get("tag")]

        return {
            "config_path": self.settings.xray.config,
            "config_error": config_error,
            "api_ok": api_ok,
            "api_error": api_error,
            "log": config.get("log") or {},
            "dns": config.get("dns") or {},
            "routing": routing_without_rules(config.get("routing") if isinstance(config.get("routing"), dict) else {}),
            "policy": config.get("policy") or {},
            "reverse": config.get("reverse") or {},
            "observatory": config.get("observatory") or {},
            "burstObservatory": config.get("burstObservatory") or {},
            "stats": config.get("stats") if isinstance(config.get("stats"), dict) else {},
            "metrics": config.get("metrics") or {},
            "transport": config.get("transport") or {},
            "outbounds": outbounds,
            "rules": rules,
            "inbound_tags": inbound_tags,
            "outbound_tags": outbound_tags,
        }

    async def tail_logs(self, kind: str = "error", lines: int = 200) -> dict[str, Any]:
        requested = str(kind or "error").strip().lower()
        if requested not in {"error", "access", "all"}:
            requested = "error"
        lines = max(20, min(int(lines or 200), 2000))
        log = {}
        try:
            log = dict((await self.read_config()).get("log") or {})
        except AgentError:
            log = {}

        paths = {
            "error": log_file_path(log, "error"),
            "access": log_file_path(log, "access"),
        }
        kinds = ("error", "access") if requested == "all" else (requested,)
        files: dict[str, dict[str, Any]] = {}
        for name in kinds:
            path = paths.get(name)
            files[name] = {
                "path": str(path) if path else None,
                "content": tail_file(path, lines) if path else "",
                "missing": path is None or not path.is_file(),
            }

        return {
            "kind": requested,
            "lines": lines,
            "loglevel": log.get("loglevel") or log.get("logLevel") or "",
            "files": files,
        }

    async def restart_logger(self) -> dict[str, Any]:
        result = await self._api_call("restart_logger", )
        await self.audit.record("update", "xray/logger")
        return result if isinstance(result, dict) else {"ok": True}

    async def list_outbounds(self) -> list[dict[str, Any]]:
        if not getattr(self, "_released_main_nic_binds", False):
            self._released_main_nic_binds = True
            try:
                from agent.support.xray_exit_bind import release_binds_on_main_nics

                await release_binds_on_main_nics()
            except Exception:
                _log.exception("failed to release main-nic exit binds")
        return await self._api_call("list_outbounds", )

    async def add_outbounds(self, outbounds: list[dict[str, Any]]) -> dict[str, Any]:
        result = await self._api_call("add_outbounds", outbounds)
        await self._ensure_outbound_binds(outbounds)
        return result

    async def edit_outbounds(self, outbounds: list[dict[str, Any]]) -> dict[str, Any]:
        result = await self._api_call("edit_outbounds", outbounds)
        await self._ensure_outbound_binds(outbounds)
        return result

    async def ensure_exit_bind(self, interface: str) -> dict[str, Any]:
        from agent.support.xray_exit_bind import ensure_interface_bind_route

        return await ensure_interface_bind_route(interface)

    async def _ensure_outbound_binds(self, outbounds: list[dict[str, Any]]) -> None:
        from agent.support.peer_egress import preserve_public_sources
        from agent.support.public_source_pin import remember_addresses
        from agent.support.xray_exit_bind import (
            ensure_interface_bind_route,
            ensure_source_address_route,
            pins_from_outbounds,
            remember_public_pins,
        )

        seen: set[str] = set()
        sources = []
        for outbound in outbounds:
            if not isinstance(outbound, dict):
                continue
            if str(outbound.get("protocol") or "").lower() != "freedom":
                continue
            stream = outbound.get("streamSettings") if isinstance(outbound.get("streamSettings"), dict) else {}
            sockopt = stream.get("sockopt") if isinstance(stream.get("sockopt"), dict) else {}
            iface = str(sockopt.get("interface") or "").strip()
            if iface and iface not in seen:
                seen.add(iface)
                await ensure_interface_bind_route(iface)
            source = str(outbound.get("sendThrough") or "").strip()
            if source and source not in sources:
                sources.append(source)

        pins = pins_from_outbounds(outbounds)
        if pins:
            await preserve_public_sources([row["ip"] for row in pins])
            await remember_addresses([(row["ip"], row["mark"]) for row in pins])

        for source in sources:
            try:
                await ensure_source_address_route(source)
            except Exception:
                _log.exception("failed to route sendThrough %s", source)

        if pins:
            await asyncio.to_thread(remember_public_pins, pins)

    async def remove_outbounds(self, tags: list[str]) -> dict[str, Any]:
        return await self._api_call("remove_outbounds", tags)

    async def list_rules(self) -> list[dict[str, Any]]:
        return await self._api_call("list_rules", )

    async def add_rules(self, rules: list[dict[str, Any]]) -> dict[str, Any]:
        return await self._api_call("add_rules", rules)

    async def append_rules(self, rules: list[dict[str, Any]]) -> dict[str, Any]:
        """Xray POST /api/rules/add?should_append=true. Never replaces the rule list."""
        result = await self._api_call("add_rules", rules, should_append=True)
        self.restrict_config_permissions()
        await self.audit.record("update", "xray/rules/append", f"count={len(rules)}")
        return result if isinstance(result, dict) else {"ok": True}

    def restrict_config_permissions(self) -> None:
        path = Path(self.settings.xray.config)
        if path.is_file():
            os.chmod(path, 0o600)

    async def httpapi_guard(self) -> dict[str, Any]:
        httpapi: dict[str, Any] = {}
        try:
            data = await self._cached_config()
        except AgentError:
            data = {}
        raw = data.get("httpapi") if isinstance(data, dict) else None
        if isinstance(raw, dict):
            httpapi = raw
        base = self.settings.xray
        return describe_httpapi_guard(httpapi, base.username, base.password)

    async def ensure_httpapi_auth(self) -> dict[str, Any]:
        """Write Agent XRAY_USERNAME/PASSWORD into httpapi when the block is empty."""
        from agent.xray_service import ensure_xray_httpapi_config

        base = self.settings.xray
        username = str(base.username or "").strip()
        password = str(base.password or "").strip()
        if username and password:
            ensure_xray_httpapi_config(
                Path(base.config),
                api_base=base.api_base,
                username=username,
                password=password,
            )
            try:
                self.restrict_config_permissions()
            except OSError:
                pass
        return await self.httpapi_guard()

    async def edit_rules(self, rules: list[dict[str, Any]]) -> dict[str, Any]:
        if not rules:
            return {"updated": 0}
        results = await bounded_gather(
            [lambda rule=rule: self._api_call("edit_rule", rule) for rule in rules],
            limit=_CLIENT_PARALLELISM,
            return_exceptions=True,
        )
        for item in results:
            if isinstance(item, AgentError):
                raise item
            if isinstance(item, Exception):
                raise AgentError("EXEC_ERROR", f"{type(item).__name__}: {item}", 500)
        return {"updated": len(rules)}

    async def remove_rules(self, tags: list[str]) -> dict[str, Any]:
        return await self._api_call("remove_rules", tags)

    async def replace_rules(self, rules: list[dict[str, Any]], routing_extras: dict[str, Any] | None = None) -> dict[str, Any]:
        """Atomically replace routing.rules (native API when available, else config section)."""
        extras = dict(routing_extras or {})
        started = time.perf_counter()
        # Prefer native /api/rules/replace — full config import validates+reloads Xray
        # and made region sync / panel ops feel stuck after v0.4.64.
        try:
            result = await self._api_call("replace_rules", list(rules), **extras)
            # /api/rules/replace writes config.json before it returns 200.
            # A second write here races that merge.
        except AgentError as exc:
            # Older/buggy Xray builds: missing replace route, or replace returns
            # invalid_json / empty body — fall back to config section write.
            message = (exc.message or "").lower()
            missing = exc.status in {404, 405, 501} or "not found" in message or "unknown" in message
            broken_body = (
                exc.status in {400, 422}
                and (
                    "invalid_json" in message
                    or "incomplete json" in message
                    or "empty or incomplete" in message
                )
            )
            if not missing and not broken_body:
                raise
            routing = {
                key: value
                for key, value in extras.items()
                if key in {"domainStrategy", "domainMatcher", "balancers"} and value is not None
            }
            routing["rules"] = list(rules)
            result = await self.replace_section("routing", routing)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        await self.audit.record(
            "update",
            "xray/rules/replace",
            f"rules_count={len(rules)} ms={elapsed_ms}",
        )
        return {
            "ok": True,
            "rules_count": len(rules),
            "ms": elapsed_ms,
            "result": result if isinstance(result, dict) else {"ok": True},
        }

    async def upsert_rules(
        self,
        *,
        remove_tags: list[str] | None = None,
        add: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        tags = [str(t).strip() for t in (remove_tags or []) if str(t).strip()]
        rows = [row for row in (add or []) if isinstance(row, dict)]
        started = time.perf_counter()
        removed = 0
        if tags:
            await self._api_call("remove_rules", tags)
            removed = len(tags)
        added = 0
        if rows:
            await self._api_call("add_rules", rows, should_append=True)
            added = len(rows)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        await self.audit.record(
            "update",
            "xray/rules/upsert",
            f"removed={removed} added={added} ms={elapsed_ms}",
        )
        return {"ok": True, "removed": removed, "added": added, "ms": elapsed_ms}

    async def test_routing(self, attrs: dict[str, Any]) -> dict[str, Any]:
        from agent.support.routing_test import test_routing_rules

        rules = await self.list_rules()
        if not rules:
            try:
                config = await self.read_config()
                routing = config.get("routing") if isinstance(config, dict) else None
                raw = routing.get("rules") if isinstance(routing, dict) else None
                if isinstance(raw, list):
                    rules = [row for row in raw if isinstance(row, dict)]
            except Exception:  # noqa: BLE001
                rules = []

        result = test_routing_rules(
            rules,
            attrs,
            config_path=self.settings.xray.config,
            binary_path=self.settings.xray.binary,
        )
        result["rules_count"] = len(rules)
        return result

    async def block_source_ips(self, source_ips: list[str], **kwargs: Any) -> dict[str, Any]:
        return await self._api_call("block_source_ips", source_ips, **kwargs)

    def cached_usage_snapshot(self, max_age: float = 30.0) -> UsageSnapshotModel | None:
        """Last full stats dump, if it is still inside the traffic sample window."""
        cached = self._usage_cache
        if cached is None:
            return None
        stored_at, snapshot = cached
        if time.monotonic() - stored_at > max_age:
            return None
        return snapshot

    def _usage_cache_max_age(self) -> float:
        interval = float(getattr(self.settings, "traffic_sample_interval", 2.0) or 2.0)
        # Cover a full slow sample cycle so parallel WG/OpenVPN work does not expire the cache.
        return max(15.0, interval * 4.0)

    async def warm_usage_cache(self) -> None:
        """Refresh grouped stats into the in-memory cache (traffic worker prewarm)."""
        await self._load_usage_snapshot()

    async def _clip_usage_snapshot(self, snapshot: UsageSnapshotModel) -> UsageSnapshotModel:
        if not scope_is_enforced("xray"):
            return snapshot
        scopes = await self.store.resource_scope_map("xray", "inbound")
        owner = current_scope()
        kept = [
            row
            for row in snapshot.inbounds
            if str(row.tag or "") != "stats" and scopes.get(str(row.tag or ""), DEFAULT_SCOPE) == owner
        ]
        return snapshot.model_copy(update={"inbounds": kept})

    async def usage_snapshot(self, *, reset_stats: bool = False) -> UsageSnapshotModel:
        if reset_stats:
            return await self._clip_usage_snapshot(await self._build_usage_snapshot(reset_stats=True))
        max_age = self._usage_cache_max_age()
        cached = self.cached_usage_snapshot(max_age)
        if cached is not None:
            return await self._clip_usage_snapshot(cached)
        if self._usage_gate is None:
            self._usage_gate = asyncio.Lock()
        async with self._usage_gate:
            cached = self.cached_usage_snapshot(max_age)
            if cached is not None:
                return await self._clip_usage_snapshot(cached)
            flight = self._usage_flight
            if flight is None or flight.done():
                flight = asyncio.create_task(self._load_usage_snapshot())
                self._usage_flight = flight
                self._usage_waiters = 0
            self._usage_waiters += 1
        try:
            return await self._clip_usage_snapshot(await flight)
        finally:
            if self._usage_gate is not None:
                async with self._usage_gate:
                    self._usage_waiters = max(0, self._usage_waiters - 1)
                    if self._usage_flight is flight:
                        if flight.done():
                            self._usage_flight = None
                        elif self._usage_waiters == 0:
                            flight.cancel()
                            self._usage_flight = None
                            flight.add_done_callback(_drain_task)

    async def _load_usage_snapshot(self, *, reset_stats: bool = False) -> UsageSnapshotModel:
        snapshot = await self._build_usage_snapshot(reset_stats=reset_stats)
        if not reset_stats:
            self._usage_cache = (time.monotonic(), snapshot)
        return snapshot

    async def billing_usage_snapshot(self) -> UsageSnapshotModel:
        """Read cumulative client counters without querying Xray inbound aggregates."""
        max_age = self._usage_cache_max_age()
        cached = self.cached_usage_snapshot(max_age)
        if cached is not None:
            return await self._clip_usage_snapshot(cached)

        billing = self._billing_usage_cache
        if billing is not None and time.monotonic() - billing[0] <= max_age:
            return await self._clip_usage_snapshot(billing[1])

        snapshot = await self._build_usage_snapshot(include_inbound_counters=False)
        self._billing_usage_cache = (time.monotonic(), snapshot)
        return await self._clip_usage_snapshot(snapshot)

    async def _build_usage_snapshot(
        self, *, reset_stats: bool = False, include_inbound_counters: bool = True,
    ) -> UsageSnapshotModel:
        reset_kw = {"reset": True} if reset_stats else {}
        queries = [
            self._api_call("stats_query_grouped", "user>>>", "user", **reset_kw),
            self._usage_identity_rows(),
            self._quota_index(),
        ]
        if include_inbound_counters:
            queries.append(self._api_call("stats_query_grouped", "inbound>>>", "inbound", **reset_kw))
        user_groups, identity_rows, quota_index, *aggregates = await gather_independent(
            *queries, return_exceptions=True,
        )
        inbound_groups = aggregates[0] if aggregates else {}
        if isinstance(user_groups, BaseException):
            raise user_groups
        if isinstance(inbound_groups, BaseException):
            raise inbound_groups
        if isinstance(identity_rows, BaseException):
            identity_rows = []
        if isinstance(quota_index, BaseException):
            quota_index = {}
        user_traffic = dict(user_groups.get("user") or {})
        inbound_traffic = dict(inbound_groups.get("inbound") or {})
        seen: set[str] = set()

        rows: list[InboundUsageModel] = []
        for inbound_id, tag, identities in identity_rows:
            counters = inbound_traffic.get(tag) or {}
            clients: list[ClientUsageModel] = []
            for cid, email in identities:
                # Xray runtime stats are keyed by email. The panel bills by
                # node_id. The protocol UUID is recorded separately and is not
                # used as the billing key when a distinct node_id exists.
                traffic = user_traffic.get(email) or {}
                if not traffic and cid and cid in user_traffic:
                    traffic = user_traffic[cid] or {}
                meta = select_quota_meta(quota_index, protocol_id=cid, email=email)
                canonical = billing_client_id(meta, protocol_id=cid, email=email)
                if not canonical:
                    continue
                if email:
                    seen.add(email)
                if cid:
                    seen.add(cid)
                seen.add(canonical)
                clients.append(
                    ClientUsageModel(
                        id=canonical,
                        email=email or None,
                        protocol_id=cid if cid and cid != canonical else None,
                        incoming=int(traffic.get("downlink") or 0),
                        outgoing=int(traffic.get("uplink") or 0),
                        inbound_id=inbound_id,
                    )
                )
            rows.append(
                InboundUsageModel(
                    id=inbound_id,
                    tag=tag,
                    incoming=int(counters.get("downlink") or sum(c.incoming for c in clients)),
                    outgoing=int(counters.get("uplink") or sum(c.outgoing for c in clients)),
                    clients=clients,
                )
            )

        leftover: list[ClientUsageModel] = []
        for email, traffic in user_traffic.items():
            label = str(email or "").strip()
            if not label or label in seen or not isinstance(traffic, dict):
                continue
            meta = select_quota_meta(quota_index, protocol_id="", email=label)
            canonical = billing_client_id(meta, protocol_id="", email=label)
            if not canonical or canonical in seen:
                continue
            seen.add(canonical)
            leftover.append(
                ClientUsageModel(
                    id=canonical,
                    email=None if canonical == label else label,
                    incoming=int(traffic.get("downlink") or 0),
                    outgoing=int(traffic.get("uplink") or 0),
                )
            )
        if leftover:
            rows.append(
                InboundUsageModel(
                    id="stats",
                    tag="stats",
                    incoming=sum(c.incoming for c in leftover),
                    outgoing=sum(c.outgoing for c in leftover),
                    clients=leftover,
                )
            )
        return UsageSnapshotModel(inbounds=rows)

    async def online_users(self) -> list[str]:
        if not await self.running():
            return []
        users = await self._api_call("online_users", )
        alias = await self._client_email_aliases()
        names = [alias.get(str(item), str(item)) for item in users]
        allowed = await self._visible_client_labels()
        if allowed is None:
            return names
        return [item for item in names if item in allowed]

    async def _visible_client_labels(self) -> set[str] | None:
        if not scope_is_enforced("xray"):
            return None
        allowed: set[str] = set()
        for inbound in await self.visible_inbounds(await self.list_inbounds()):
            for client in (inbound.get("settings") or {}).get("clients") or []:
                if not isinstance(client, dict):
                    continue
                for key in (client.get("email"), client.get("id"), client.get("node_id")):
                    label = str(key or "").strip()
                    if label:
                        allowed.add(label)
        return allowed

    async def online_ips_map(self) -> dict[str, Any]:
        if not await self.running():
            return {}
        try:
            body = await self._api_call("online_all", )
        except AgentError as exc:
            if exc.status in (404, 405, 501, 422):
                # Older Xray builds lack online/all — assemble from iplist locally
                # so panel still gets one bulk /stats/online/ips (or /stats/live) call.
                return await self._online_ips_map_from_iplist()
            raise

        users = body.get("users") or []
        if isinstance(users, dict):
            rows = [{"email": key, "ips": value} for key, value in users.items()]
        elif isinstance(users, list):
            rows = [row for row in users if isinstance(row, dict)]
        else:
            rows = []

        alias = await self._client_email_aliases()
        out: dict[str, Any] = {}
        for row in rows:
            email = str(row.get("email") or row.get("id") or "").strip()
            if email == "":
                continue
            ips = retain_fresh_online_ips(row["ips"] if "ips" in row else row)
            out[email] = ips
            cid = alias.get(email)
            if cid and cid != email:
                out[cid] = ips
        allowed = await self._visible_client_labels()
        if allowed is None:
            return out
        return {key: value for key, value in out.items() if key in allowed}

    async def _online_ips_map_from_iplist(self) -> dict[str, Any]:
        """Fallback when GET /api/stats/online/all is missing (localhost iplist loop)."""
        try:
            raw_users = await self._api_call("online_users", )
        except AgentError:
            return {}

        emails = [str(item).strip() for item in raw_users or [] if str(item).strip()]
        alias = await self._client_email_aliases()

        async def fetch(email: str) -> tuple[str, Any]:
            try:
                ips = await self._api_call("online_ips", email)
            except AgentError:
                ips = []
            return email, ips

        budget = read_deadline.get() or READ_BUDGET_SECONDS
        try:
            parts = await asyncio.wait_for(
                bounded_gather(
                    [lambda email=email: fetch(email) for email in emails],
                    limit=_CLIENT_PARALLELISM,
                ),
                timeout=budget,
            )
        except asyncio.TimeoutError as exc:
            raise AgentError(
                "UPSTREAM_TIMEOUT",
                "online ip fallback timed out before every client was read",
                503,
            ) from exc
        out: dict[str, Any] = {}
        for part in parts:
            if not isinstance(part, tuple):
                continue
            email, ips = part
            out[email] = ips
            cid = alias.get(email)
            if cid and cid != email:
                out[cid] = ips
        allowed = await self._visible_client_labels()
        if allowed is None:
            return out
        return {key: value for key, value in out.items() if key in allowed}

    async def _usage_identity_rows(self) -> tuple[tuple[Any, str, tuple[tuple[str, str], ...]], ...]:
        config = await self._cached_config()
        cached = self._usage_identity_cache
        if cached is not None and cached[0] is config:
            return cached[1]

        rows: list[tuple[Any, str, tuple[tuple[str, str], ...]]] = []
        for raw in config.get("inbounds") or []:
            if not isinstance(raw, dict) or self._is_api_inbound(raw):
                continue
            tag = str(raw.get("tag") or "")
            inbound_id = self.id_from_tag(tag)
            if inbound_id is None:
                inbound_id = raw.get("id", tag)
            settings = raw.get("settings") if isinstance(raw.get("settings"), dict) else {}
            clients: list[tuple[str, str]] = []
            for client in settings.get("clients") or settings.get("users") or []:
                if not isinstance(client, dict):
                    continue
                clients.append(
                    (str(client.get("id") or "").strip(), str(client.get("email") or "").strip())
                )
            rows.append((inbound_id, tag, tuple(clients)))
        identity_rows = tuple(rows)
        self._usage_identity_cache = (config, identity_rows)
        return identity_rows

    async def _client_email_aliases(self) -> dict[str, str]:
        alias: dict[str, str] = {}
        try:
            for _inbound_id, _tag, clients in await self._usage_identity_rows():
                for cid, email in clients:
                    if email and cid:
                        alias[email] = cid
        except Exception:
            return {}
        return alias

    async def online_traffic(self) -> dict[str, dict[str, int]]:
        from agent.support.online_traffic import online_traffic_from_snapshot

        try:
            body = await self._api_call("online_traffic", )
        except AgentError as exc:
            if exc.status != 404:
                raise
            return await online_traffic_from_snapshot(self)

        users = body.get("users") or {}
        if not isinstance(users, dict):
            return await online_traffic_from_snapshot(self)
        try:
            alias = await self._client_email_aliases()
        except Exception:
            alias = {}
        out: dict[str, dict[str, int]] = {}
        for email, row in users.items():
            if not isinstance(row, dict):
                continue
            entry: dict[str, int] = {}
            for key in ("uplink", "downlink", "sessions"):
                if key in row and row[key] is not None:
                    entry[key] = int(row[key])
            label = str(email)
            out[label] = entry
            canonical = alias.get(label)
            if canonical and canonical != label:
                out[canonical] = entry
        # Xray /api/stats/online/traffic may return session presence without
        # uplink/downlink; fall back to QueryStats snapshot counters.
        if out and not any(
            int(row.get("uplink") or 0) > 0 or int(row.get("downlink") or 0) > 0
            for row in out.values()
        ):
            return await online_traffic_from_snapshot(self)
        return out
