import time
from collections import defaultdict

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBasic, HTTPBasicCredentials, HTTPBearer

from agent.auth_scope import DEFAULT_SCOPE, set_current_scope, set_request_isolation
from agent.config import AgentSettings
from agent.errors import error_body
from agent.logutil import get_logger

security_bearer = HTTPBearer(auto_error=False)
security_basic = HTTPBasic(auto_error=False)
log = get_logger("auth")

_FAIL_WINDOW = 60
_MAX_FAILURES = 20
_failures: dict[str, list[float]] = defaultdict(list)


def _record_failure(key: str) -> None:
    now = time.time()
    bucket = _failures[key]
    bucket.append(now)
    _failures[key] = [t for t in bucket if now - t < _FAIL_WINDOW]
    if len(_failures[key]) >= _MAX_FAILURES:
        log.warning("auth rate-limited client=%s", key)
        raise HTTPException(status_code=429, detail=error_body("INVALID_CREDENTIALS", "Too many auth failures"))


def _clear_failures(key: str) -> None:
    _failures.pop(key, None)


async def verify_auth(
    request: Request,
    bearer: HTTPAuthorizationCredentials | None = Depends(security_bearer),
    basic: HTTPBasicCredentials | None = Depends(security_basic),
) -> None:
    from agent.runtime import RuntimeTrace

    with RuntimeTrace.span("middleware.auth"):
        settings: AgentSettings = request.app.state.settings
        client_key = request.client.host if request.client else "unknown"

        token = settings.auth_token
        if not token and not (settings.auth_username and settings.auth_password):
            log.error("auth not configured path=%s client=%s", request.url.path, client_key)
            raise HTTPException(
                status_code=500,
                detail=error_body("CONFIG_NOT_FOUND", "Agent auth is not configured"),
            )

        if bearer and bearer.credentials:
            if token and bearer.credentials == token:
                request.state.host_authenticated = True
                set_current_scope(DEFAULT_SCOPE)
                set_request_isolation(True)
                _clear_failures(client_key)
                return
            store = getattr(request.app.state, "store", None)
            scope = await store.scope_for_token(bearer.credentials) if store is not None else None
            if scope:
                set_current_scope(scope)
                set_request_isolation(True)
                _clear_failures(client_key)
                return
            _record_failure(client_key)
            log.warning("invalid bearer token path=%s client=%s", request.url.path, client_key)
            raise HTTPException(status_code=401, detail=error_body("INVALID_CREDENTIALS", "Invalid bearer token"))

        if basic and settings.auth_username and settings.auth_password:
            if basic.username == settings.auth_username and basic.password == settings.auth_password:
                request.state.host_authenticated = True
                set_current_scope(DEFAULT_SCOPE)
                set_request_isolation(True)
                _clear_failures(client_key)
                return
            _record_failure(client_key)
            log.warning("invalid basic credentials path=%s client=%s", request.url.path, client_key)
            raise HTTPException(status_code=401, detail=error_body("INVALID_CREDENTIALS", "Invalid basic credentials"))

        if token:
            _record_failure(client_key)
            log.warning("bearer token required path=%s client=%s", request.url.path, client_key)
            raise HTTPException(status_code=401, detail=error_body("INVALID_CREDENTIALS", "Bearer token required"))

        _record_failure(client_key)
        log.warning("authentication required path=%s client=%s", request.url.path, client_key)
        raise HTTPException(status_code=401, detail=error_body("INVALID_CREDENTIALS", "Authentication required"))
