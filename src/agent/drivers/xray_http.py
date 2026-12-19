from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx

from agent.asyncutil import read_deadline
from agent.config import XraySettings
from agent.errors import AgentError
from agent.logutil import get_logger
from agent.runtime import RuntimeTrace

_log = get_logger("xray.http")
# Panel single-client calls give up at 15s. Warn while the Xray call is still
# open so the hang is visible before that timeout, not only after it returns.
_SLOW_CALL_WARN_SECONDS = 3.0
_SLOW_CALL_INFO_SECONDS = 1.0

# Xray iplist keeps addresses after the session ends. lastSeen older than this
# is not a live connection (carrier flaps / leftover rows).
ONLINE_IP_MAX_AGE_SECONDS = 60


def ip_last_seen_unix(value: Any) -> float | None:
    """Unix seconds from an iplist lastSeen value. Milliseconds are scaled down."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, dict):
        for key in ("lastSeen", "last_seen", "connected_at", "time", "timestamp", "seconds"):
            if key in value and value[key] not in (None, ""):
                return ip_last_seen_unix(value[key])
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            value = float(text)
        except ValueError:
            return None
    if not isinstance(value, (int, float)):
        return None
    seen = float(value)
    if seen <= 0:
        return None
    if seen > 10_000_000_000:
        seen = seen / 1000.0
    return seen


def is_fresh_ip_last_seen(
    value: Any,
    *,
    now: float | None = None,
    max_age: float = ONLINE_IP_MAX_AGE_SECONDS,
) -> bool:
    seen = ip_last_seen_unix(value)
    if seen is None:
        return False
    current = time.time() if now is None else float(now)
    age = current - seen
    return -30.0 <= age <= max_age


def _is_ip_last_seen_map(ips: dict[Any, Any]) -> bool:
    sample = next(iter(ips.values()), None)
    if isinstance(sample, bool) or sample is None:
        return False
    if isinstance(sample, (int, float)):
        return True
    if isinstance(sample, str):
        return ip_last_seen_unix(sample) is not None
    if isinstance(sample, dict):
        return ip_last_seen_unix(sample) is not None
    return False


def retain_fresh_online_ips(
    ips: Any,
    *,
    now: float | None = None,
    max_age: float = ONLINE_IP_MAX_AGE_SECONDS,
) -> Any:
    """Drop iplist entries whose lastSeen is older than max_age.

    A list of bare IP strings has no timestamp and is returned unchanged.
    """
    if not isinstance(ips, dict) or not ips or not _is_ip_last_seen_map(ips):
        return ips
    current = time.time() if now is None else float(now)
    return {
        str(ip): seen
        for ip, seen in ips.items()
        if is_fresh_ip_last_seen(seen, now=current, max_age=max_age)
    }


def format_xray_api_error(
    status: int,
    resolved: str,
    body: Any,
    *,
    raw_text: str = "",
) -> str:
    """Build a verbose error line from Xray httpapi JSON (error/code/details/runtime_applied)."""
    prefix = f"Xray HTTP API error ({status}) [{resolved}]"
    if isinstance(body, dict):
        chunks: list[str] = []
        seen: set[str] = set()

        def add(part: str) -> None:
            text = " ".join(str(part or "").split())
            if not text or text in seen:
                return
            seen.add(text)
            chunks.append(text)

        add(body.get("error"))
        add(body.get("message"))
        code = body.get("code")
        if code:
            add(f"code={code}")

        details = body.get("details")
        if isinstance(details, list):
            for item in details[:12]:
                add(item)
        elif details:
            add(details)

        if body.get("runtime_applied") is True:
            add("runtime_applied=true")

        if chunks:
            return f"{prefix}: {' | '.join(chunks)}"
        return f"{prefix}: {json.dumps(body, ensure_ascii=False)[:1500]}"

    text = " ".join(str(raw_text or body or "unknown").split())
    return f"{prefix}: {text[:1500]}"


class XrayHttpClient:
    """Client for customized Xray-core HTTP API (`app/httpapi`)."""

    def __init__(self, settings: XraySettings, transport: httpx.AsyncBaseTransport | None = None):
        self.settings = settings
        self._client = httpx.AsyncClient(
            base_url=settings.api_base.rstrip("/"),
            auth=(
                (settings.username, settings.password)
                if settings.username and settings.password
                else None
            ),
            timeout=httpx.Timeout(settings.timeout, connect=settings.connect_timeout),
            headers={"Accept": "application/json"},
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    def close(self) -> None:
        try:
            close = getattr(self._client, "close", None)
            if callable(close):
                close()
        except Exception:
            pass

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict | list | None = None,
        json_body: Any = None,
        files: Any = None,
        data: Any = None,
        serialized: bool = True,
    ) -> Any:
        headers = {"Content-Type": "application/json"} if files is None and json_body is not None else None
        method_u = method.upper()
        route = f"{method_u} {path}"
        if isinstance(params, dict) and params:
            route = f"{route}?{self._route_query(path, params)}"
        span = RuntimeTrace.safe_name(f"xray.{method_u}.{path.rstrip('/').split('/')[-1] or 'root'}")
        started = time.perf_counter()
        slow = asyncio.create_task(self._warn_if_slow(route))
        deadline = read_deadline.get() if method_u == "GET" else None
        try:
            with RuntimeTrace.span(span):
                request = self._client.request(
                    method,
                    path,
                    params=params,
                    json=json_body if files is None else None,
                    files=files,
                    data=data,
                    headers=headers,
                )
                if deadline is not None and deadline > 0:
                    response = await asyncio.wait_for(request, timeout=deadline)
                else:
                    response = await request
        except (asyncio.TimeoutError, httpx.TimeoutException) as exc:
            raise AgentError(
                "UPSTREAM_TIMEOUT",
                f"Xray HTTP API timed out [{route}]",
                503,
            ) from exc
        except httpx.HTTPError as exc:
            raise AgentError(
                "CONFIG_NOT_FOUND",
                f"Xray HTTP API unreachable [{route}]: {exc}",
                502,
            ) from exc
        finally:
            slow.cancel()
            elapsed = time.perf_counter() - started
            if elapsed >= _SLOW_CALL_INFO_SECONDS:
                level = _log.warning if elapsed >= _SLOW_CALL_WARN_SECONDS else _log.info
                level("xray api call finished route=%s ms=%.0f", route, elapsed * 1000)

        # Prefer the concrete URL httpx resolved (includes query).
        try:
            resolved = f"{method_u} {response.request.url}"
        except Exception:
            resolved = route

        if response.status_code == 401:
            raise AgentError(
                "INVALID_CREDENTIALS",
                f"Xray HTTP API unauthorized [{resolved}]",
                401,
            )

        if response.status_code >= 400:
            code_hint = ""
            body: Any = None
            raw_text = response.text or ""
            try:
                body = response.json()
            except Exception:
                body = None

            if isinstance(body, dict):
                code_hint = str(body.get("code") or "").strip().lower()
                message = format_xray_api_error(response.status_code, resolved, body)
            else:
                message = format_xray_api_error(
                    response.status_code,
                    resolved,
                    body,
                    raw_text=raw_text,
                )

            detail = message
            message_lower = message.lower()
            # Offline users: Xray iplist returns 404 "...>>>online not found" — not missing config.
            if response.status_code == 404 and "online not found" in message_lower:
                _log.debug(
                    "xray user has no online session status=%s route=%s",
                    response.status_code,
                    resolved,
                )
                raise AgentError("USER_OFFLINE", detail, 404)

            if isinstance(body, dict):
                _log.warning(
                    "xray api rejected request status=%s route=%s body=%s",
                    response.status_code,
                    resolved,
                    json.dumps(body, ensure_ascii=False)[:3000],
                )
            elif raw_text.strip():
                _log.warning(
                    "xray api rejected request status=%s route=%s body=%s",
                    response.status_code,
                    resolved,
                    raw_text[:3000],
                )
            # Bare Go mux 404s mean the custom HTTP API routes are missing (stock Xray).
            if response.status_code == 404 or "page not found" in message_lower:
                raise AgentError("CONFIG_NOT_FOUND", detail, 404)
            if response.status_code in {401, 403}:
                raise AgentError("INVALID_CREDENTIALS", detail, response.status_code)
            if response.status_code == 413 or code_hint == "payload_too_large":
                raise AgentError("PAYLOAD_TOO_LARGE", detail, 413)
            raise AgentError(
                "VALIDATION_ERROR",
                detail,
                response.status_code if response.status_code >= 400 else 422,
            )

        if not response.content:
            return {}
        try:
            return response.json()
        except Exception:
            return {"raw": response.text}

    @staticmethod
    def _route_query(path: str, params: dict) -> str:
        parts: list[str] = []
        tag = params.get("tag")
        email = params.get("email")
        if tag:
            parts.append(f"tag={tag}")
        if email:
            parts.append(f"email={email}")
        elif str(path).rstrip("/").endswith("/inbounds/users"):
            parts.append("users=all")
        return "&".join(str(part) for part in parts) or "filtered"

    @staticmethod
    async def _warn_if_slow(route: str) -> None:
        try:
            await asyncio.sleep(_SLOW_CALL_WARN_SECONDS)
        except asyncio.CancelledError:
            return
        _log.warning(
            "xray api still waiting after %.0fs route=%s",
            _SLOW_CALL_WARN_SECONDS,
            route,
        )

    async def get(self, path: str, params: dict | list | None = None) -> Any:
        return await self._request("GET", path, params=params)

    async def post(self, path: str, payload: dict | None = None, *, serialized: bool = True) -> Any:
        return await self._request("POST", path, json_body=payload or {}, serialized=serialized)

    async def system(self) -> dict[str, Any]:
        return await self.get("/api/stats/sys")

    async def online_users(self) -> list[str]:
        body = await self.get("/api/stats/online/users")
        users: list[str] = []
        for item in body.get("users") or []:
            if isinstance(item, str) and item.strip():
                users.append(item.strip())
                continue
            if isinstance(item, dict):
                value = item.get("email") or item.get("id") or item.get("user")
                if value:
                    users.append(str(value))
        return users

    async def online_ips(self, email: str) -> list[str]:
        """Return currently-online client IPs.

        Xray returns 404 ``...>>>online not found`` when the user is offline.
        That is a normal empty result, not a missing config.
        iplist rows whose lastSeen is older than a minute are omitted.
        """
        return list((await self.online_ip_last_seen(email)).keys())

    async def online_ip_last_seen(self, email: str) -> dict[str, Any]:
        """Fresh iplist rows as ``{ip: lastSeen}``. Stale rows are omitted."""
        try:
            body = await self.get("/api/stats/online/iplist", params={"email": email})
        except AgentError as exc:
            message = str(exc.message or "").lower()
            if (
                exc.status == 404
                or exc.code == "USER_OFFLINE"
                or "online not found" in message
            ):
                return {}
            raise
        ips = retain_fresh_online_ips(body.get("ips") or {})
        if isinstance(ips, dict):
            return {str(ip): seen for ip, seen in ips.items() if str(ip).strip()}
        return {}

    async def online_all(self, emails: list[str] | None = None) -> dict[str, Any]:
        params = [("email", email) for email in emails] if emails else None
        return await self.get("/api/stats/online/all", params=params)

    async def online_traffic(self, *, reset: bool = False) -> dict[str, Any]:
        params: dict[str, str] = {}
        if reset:
            params["reset"] = "true"
        return await self.get("/api/stats/online/traffic", params=params or None)

    async def stats_query(
        self,
        pattern: str,
        *,
        reset: bool = False,
        online_only: bool = False,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"pattern": pattern}
        if reset:
            params["reset"] = "true"
        if online_only:
            params["online_only"] = "true"
        body = await self.get("/api/stats/query", params=params)
        return list(body.get("stat") or [])

    async def stats_query_grouped(
        self,
        pattern: str,
        group: str | None = None,
        *,
        online_only: bool = False,
        reset: bool = False,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"pattern": pattern, "grouped": "true"}
        if group:
            params["group"] = group
        if online_only:
            params["online_only"] = "true"
        if reset:
            params["reset"] = "true"
        body = await self.get("/api/stats/query", params=params)
        return dict(body.get("stats") or {})

    async def reset_user_traffic(self, email: str) -> None:
        await asyncio.gather(
            self.get("/api/stats", params={"name": f"user>>>{email}>>>traffic>>>uplink", "reset": "true"}),
            self.get("/api/stats", params={"name": f"user>>>{email}>>>traffic>>>downlink", "reset": "true"}),
        )

    async def restart_logger(self) -> dict[str, Any]:
        return await self.post("/api/logger/restart")

    async def list_inbounds(self) -> list[dict[str, Any]]:
        body = await self.get("/api/inbounds/list")
        return list(body.get("inbounds") or [])

    async def add_inbounds(self, inbounds: list[dict[str, Any]]) -> dict[str, Any]:
        return await self.post("/api/inbounds/add", {"inbounds": inbounds})

    async def edit_inbounds(
        self,
        inbounds: list[dict[str, Any]],
        *,
        preserve_clients: bool | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"inbounds": inbounds}
        if preserve_clients is not None:
            payload["preserve_clients"] = bool(preserve_clients)
        return await self.post("/api/inbounds/edit", payload)

    async def remove_inbounds(self, tags: list[str]) -> dict[str, Any]:
        return await self.post("/api/inbounds/remove", {"tags": tags})

    @staticmethod
    def _is_http_route_missing(exc: AgentError) -> bool:
        if int(exc.status or 0) in {404, 405, 501}:
            return True
        message = str(exc.message or "").lower()
        return "404 page not found" in message or "xray http api error (404)" in message

    @staticmethod
    def _client_email(client: dict[str, Any]) -> str:
        return str(client.get("email") or "").strip()

    @staticmethod
    def _inbound_clients(inbound: dict[str, Any]) -> list[dict[str, Any]]:
        from agent.support import xray_client_rows

        return [dict(row) for row in xray_client_rows(inbound)]

    @staticmethod
    def _strip_panel_inbound_fields(inbound: dict[str, Any]) -> dict[str, Any]:
        payload = dict(inbound)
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
        return payload

    async def _find_inbound_by_tag(self, tag: str) -> dict[str, Any]:
        wanted = str(tag or "").strip()
        for row in await self.list_inbounds():
            if not isinstance(row, dict):
                continue
            if str(row.get("tag") or "").strip() == wanted:
                return dict(row)
        raise AgentError("CONFIG_NOT_FOUND", f"Inbound [{tag}] not found", 404)

    async def _mutate_users_via_inbound_edit(
        self,
        tag: str,
        clients: list[dict[str, Any]],
        *,
        mode: str,
        protocol: str | None = None,
        inbound_settings: dict[str, Any] | None = None,
        remove_emails: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Fallback when /api/inbounds/users/* is missing (older/partial Xray HTTP API).

        Merges clients into the live inbound and POSTs /api/inbounds/edit with
        preserve_clients=false so runtime + config pick up the user list.
        """
        from agent.support import xray_protocol_user

        current = await self._find_inbound_by_tag(tag)
        proto = str(protocol or current.get("protocol") or "vless").strip().lower()
        existing = self._inbound_clients(current)
        by_email: dict[str, dict[str, Any]] = {}
        by_id: dict[str, dict[str, Any]] = {}
        extras: list[dict[str, Any]] = []
        for row in existing:
            email = self._client_email(row)
            cid = str(row.get("id") or "").strip()
            if email:
                by_email[email] = row
            if cid:
                by_id[cid] = row
            if not email and not cid:
                extras.append(row)

        def _client_id(row: dict[str, Any]) -> str:
            return str(row.get("id") or "").strip()

        mode_key = str(mode or "upsert").strip().lower()
        applied = 0
        errors: list[dict[str, str]] = []

        if mode_key == "remove":
            drop = {str(email).strip() for email in (remove_emails or []) if str(email).strip()}
            before = len(by_email) + len([row for row in extras if _client_id(row) in drop])
            by_email = {email: row for email, row in by_email.items() if email not in drop}
            by_id = {cid: row for cid, row in by_id.items() if self._client_email(row) not in drop and cid not in drop}
            extras = [row for row in extras if _client_id(row) not in drop]
            applied = max(0, before - (len(by_email) + len(extras)))
        else:
            for raw in clients:
                if not isinstance(raw, dict):
                    errors.append({"email": "", "message": "client must be an object"})
                    continue
                email = self._client_email(raw)
                cid = _client_id(raw)
                try:
                    native = xray_protocol_user(proto, raw)
                except Exception as exc:  # noqa: BLE001
                    errors.append({"email": email, "message": f"{type(exc).__name__}: {exc}"})
                    continue
                # Canonical identity is panel node_id (Xray id); email is alias.
                target = by_id.get(cid) if cid else None
                if target is None and email:
                    target = by_email.get(email)
                if mode_key == "add":
                    if target is not None:
                        errors.append({"email": email, "message": "client already exists"})
                        continue
                    if cid:
                        by_id[cid] = native
                    if email:
                        by_email[email] = native
                    if not cid and not email:
                        extras.append(native)
                    applied += 1
                elif mode_key == "edit":
                    if target is None:
                        errors.append({"email": email, "message": "client not found"})
                        continue
                    merged_row = {**target, **native}
                    old_email = self._client_email(target)
                    old_id = _client_id(target)
                    if old_email and old_email in by_email and by_email[old_email] is target:
                        del by_email[old_email]
                    if old_id and old_id in by_id and by_id[old_id] is target:
                        del by_id[old_id]
                    new_email = self._client_email(merged_row) or old_email
                    new_id = _client_id(merged_row) or old_id
                    if new_email:
                        by_email[new_email] = merged_row
                    if new_id:
                        by_id[new_id] = merged_row
                    applied += 1
                else:  # upsert
                    if target is not None:
                        merged_row = {**target, **native}
                        old_email = self._client_email(target)
                        old_id = _client_id(target)
                        if old_email and old_email in by_email and by_email[old_email] is target:
                            del by_email[old_email]
                        if old_id and old_id in by_id and by_id[old_id] is target:
                            del by_id[old_id]
                        new_email = self._client_email(merged_row) or old_email
                        new_id = _client_id(merged_row) or old_id
                        if new_email:
                            by_email[new_email] = merged_row
                        if new_id:
                            by_id[new_id] = merged_row
                    elif cid:
                        by_id[cid] = native
                        if email:
                            by_email[email] = native
                    elif email:
                        by_email[email] = native
                    else:
                        extras.append(native)
                    applied += 1

        settings = dict(current.get("settings") or {})
        if isinstance(inbound_settings, dict):
            for key, value in inbound_settings.items():
                if key not in {"clients", "users"}:
                    settings[key] = value
        # One email → one row. by_id keeps every uuid, so a protocol move that
        # stored a second id under the same email would otherwise be written back.
        deduped: list[dict[str, Any]] = []
        seen: set[int] = set()
        for row in extras:
            marker = id(row)
            if marker in seen:
                continue
            seen.add(marker)
            deduped.append(row)
        for row in by_email.values():
            marker = id(row)
            if marker in seen:
                continue
            seen.add(marker)
            deduped.append(row)
        for row in by_id.values():
            email = self._client_email(row)
            if email and by_email.get(email) is not row:
                continue
            marker = id(row)
            if marker in seen:
                continue
            seen.add(marker)
            deduped.append(row)
        settings["clients"] = deduped
        settings["users"] = []
        if proto == "vless":
            settings.setdefault("decryption", "none")

        payload = self._strip_panel_inbound_fields(current)
        payload["tag"] = tag
        payload["protocol"] = proto
        payload["settings"] = settings
        await self.edit_inbounds([payload], preserve_clients=False)

        failed = len(errors)
        return {
            "succeeded": applied,
            "failed": failed,
            "errors": errors,
            "added_users": applied if mode_key in {"add", "upsert"} else 0,
            "updated_users": applied if mode_key == "edit" else 0,
            "removed_users": applied if mode_key == "remove" else 0,
            "fallback": "inbounds/edit",
        }

    async def _users_request(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        tag: str,
        clients: list[dict[str, Any]],
        mode: str,
        protocol: str | None = None,
        inbound_settings: dict[str, Any] | None = None,
        remove_emails: list[str] | None = None,
        parallel: bool = False,
    ) -> dict[str, Any]:
        try:
            result = await self.post(path, payload, serialized=not parallel)
            return result if isinstance(result, dict) else {"status": "ok", "result": result}
        except AgentError as exc:
            # A parallel caller retries the whole chunk as one write. Falling
            # back here would edit the inbound once per client, concurrently.
            if parallel or not self._is_http_route_missing(exc):
                raise
            return await self._mutate_users_via_inbound_edit(
                tag,
                clients,
                mode=mode,
                protocol=protocol,
                inbound_settings=inbound_settings,
                remove_emails=remove_emails,
            )

    async def add_users(
        self,
        tag: str,
        clients: list[dict[str, Any]],
        *,
        protocol: str | None = None,
        inbound_settings: dict[str, Any] | None = None,
        atomic: bool = False,
        parallel: bool = False,
    ) -> dict[str, Any]:
        from agent.support import xray_users_settings

        inbound: dict[str, Any] = {
            "tag": tag,
            "settings": xray_users_settings(protocol or "vless", inbound_settings, clients),
        }
        if protocol:
            inbound["protocol"] = protocol
        payload: dict[str, Any] = {"inbounds": [inbound]}
        if atomic:
            payload["atomic"] = True
        return await self._users_request(
            "/api/inbounds/users/add",
            payload,
            tag=tag,
            clients=clients,
            mode="add",
            protocol=protocol,
            inbound_settings=inbound_settings,
            parallel=parallel,
        )

    async def edit_users(
        self,
        tag: str,
        clients: list[dict[str, Any]],
        *,
        protocol: str | None = None,
        inbound_settings: dict[str, Any] | None = None,
        atomic: bool = False,
        parallel: bool = False,
    ) -> dict[str, Any]:
        from agent.support import xray_users_settings

        inbound: dict[str, Any] = {
            "tag": tag,
            "settings": xray_users_settings(protocol or "vless", inbound_settings, clients),
        }
        if protocol:
            inbound["protocol"] = protocol
        payload: dict[str, Any] = {"inbounds": [inbound]}
        if atomic:
            payload["atomic"] = True
        return await self._users_request(
            "/api/inbounds/users/edit",
            payload,
            tag=tag,
            clients=clients,
            mode="edit",
            protocol=protocol,
            inbound_settings=inbound_settings,
            parallel=parallel,
        )

    async def upsert_users(
        self,
        tag: str,
        clients: list[dict[str, Any]],
        *,
        protocol: str | None = None,
        inbound_settings: dict[str, Any] | None = None,
        atomic: bool = False,
    ) -> dict[str, Any]:
        from agent.support import xray_users_settings

        inbound: dict[str, Any] = {
            "tag": tag,
            "settings": xray_users_settings(protocol or "vless", inbound_settings, clients),
        }
        if protocol:
            inbound["protocol"] = protocol
        payload: dict[str, Any] = {"inbounds": [inbound]}
        if atomic:
            payload["atomic"] = True
        return await self._users_request(
            "/api/inbounds/users/upsert",
            payload,
            tag=tag,
            clients=clients,
            mode="upsert",
            protocol=protocol,
            inbound_settings=inbound_settings,
        )

    async def remove_users(self, tag: str, emails: list[str], *, atomic: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {"tag": tag, "emails": emails}
        if atomic:
            payload["atomic"] = True
        try:
            result = await self.post("/api/inbounds/users/remove", payload)
            return result if isinstance(result, dict) else {"status": "ok", "result": result}
        except AgentError as exc:
            if not self._is_http_route_missing(exc):
                raise
            return await self._mutate_users_via_inbound_edit(
                tag,
                [],
                mode="remove",
                remove_emails=list(emails),
            )

    async def list_users(self, tag: str, email: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"tag": tag}
        if email:
            params["email"] = email
        try:
            body = await self.get("/api/inbounds/users", params=params)
            return list(body.get("users") or [])
        except AgentError as exc:
            if not self._is_http_route_missing(exc):
                raise
            users = self._inbound_clients(await self._find_inbound_by_tag(tag))
            if email:
                wanted = str(email).strip()
                users = [row for row in users if self._client_email(row) == wanted]
            return users

    async def list_outbounds(self) -> list[dict[str, Any]]:
        body = await self.get("/api/outbounds/list")
        return list(body.get("outbounds") or body.get("items") or [])

    async def add_outbounds(self, outbounds: list[dict[str, Any]]) -> dict[str, Any]:
        return await self.post("/api/outbounds/add", {"outbounds": outbounds})

    async def edit_outbounds(self, outbounds: list[dict[str, Any]]) -> dict[str, Any]:
        return await self.post("/api/outbounds/edit", {"outbounds": outbounds})

    async def remove_outbounds(self, tags: list[str]) -> dict[str, Any]:
        return await self.post("/api/outbounds/remove", {"tags": tags})

    async def list_rules(self) -> list[dict[str, Any]]:
        body = await self.get("/api/rules/list")
        return list(body.get("rules") or body.get("items") or [])

    async def add_rules(self, rules: list[dict[str, Any]], *, should_append: bool = False) -> dict[str, Any]:
        return await self._request(
            "POST",
            "/api/rules/add",
            params={"should_append": "true" if should_append else "false"},
            json_body={"routing": {"rules": rules}},
        )

    async def edit_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        rule_tag = str(rule.get("ruleTag") or rule.get("tag") or "").strip()
        payload: dict[str, Any] = {"rule": rule}
        if rule_tag:
            payload["rule_tag"] = rule_tag
        return await self.post("/api/rules/edit", payload)

    async def remove_rules(self, tags: list[str]) -> dict[str, Any]:
        # HTTPAPI accepts rule_tags / ruleTags / tags.
        return await self.post("/api/rules/remove", {"rule_tags": tags, "ruleTags": tags, "tags": tags})

    async def replace_rules(self, rules: list[dict[str, Any]], **routing_extras: Any) -> dict[str, Any]:
        """Atomically replace routing.rules. Omit balancers to keep existing ones."""
        allowed = {"domainStrategy", "domainMatcher", "balancers"}
        extras = {
            key: value
            for key, value in routing_extras.items()
            if value is not None and key in allowed
        }
        routing: dict[str, Any] = dict(extras)
        routing["rules"] = list(rules)
        # Prefer wrapped form (same as /api/rules/add). Flat body is accepted by
        # newer builds; older ones sometimes return invalid_json on flat payloads.
        try:
            return await self.post("/api/rules/replace", {"routing": routing})
        except AgentError as exc:
            message = (exc.message or "").lower()
            if exc.status != 400 and "invalid_json" not in message and "incomplete json" not in message:
                raise
            flat: dict[str, Any] = {"rules": list(rules)}
            flat.update(extras)
            return await self.post("/api/rules/replace", flat)

    async def block_source_ips(
        self,
        source_ips: list[str],
        *,
        outbound: str = "blocked",
        inbound: str | None = None,
        rule_tag: str = "sourceIpBlock",
        reset: bool = False,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "outbound": outbound,
            "rule_tag": rule_tag,
            "reset": reset,
            "source_ips": source_ips,
        }
        if inbound:
            payload["inbound"] = inbound
        return await self.post("/api/sourceip/block", payload)

    async def import_config(self, config: dict[str, Any], path: str | None = None) -> dict[str, Any]:
        files = {
            "file": ("config.json", json.dumps(config).encode("utf-8"), "application/json"),
        }
        data = {"path": path} if path else None
        return await self._request("POST", "/api/config/import", files=files, data=data)
