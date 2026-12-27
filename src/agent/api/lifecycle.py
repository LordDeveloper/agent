from __future__ import annotations

from fastapi import APIRouter, Body, Depends, Query, Request

from agent.asyncutil import maybe_await
from agent.errorlog import CoreErrorLog
from agent.errors import AgentError, raise_agent_error
from agent.ops import install_core as run_install
from agent.routing import slug_for

from typing import Any, Callable


async def health_payload(driver: Any, request: Request) -> dict[str, Any]:
    info = await request.app.state.registry.core_info(driver)
    return {
        "success": True,
        "service": "agent",
        "core": info.key,
        "slug": slug_for(info.key),
        **info.model_dump(exclude={"enabled"}),
    }


def get_errors(request: Request) -> CoreErrorLog:
    return request.app.state.errors


def attach_lifecycle(router: APIRouter, *, core: str, get_driver: Callable) -> None:
    @router.get("/health")
    async def core_health(request: Request, driver=Depends(get_driver)):
        return await health_payload(driver, request)

    @router.post("/install")
    async def core_install(request: Request, body: dict[str, Any] | None = Body(default=None)):
        payload = body or {}
        token = payload.get("github_token")
        force = bool(payload.get("force"))
        tag_raw = payload.get("tag") or payload.get("version") or payload.get("release_tag")
        tag = tag_raw.strip() if isinstance(tag_raw, str) and tag_raw.strip() else None
        try:
            result = await run_install(
                core,
                github_token=token if isinstance(token, str) else None,
                force=force,
                tag=tag,
            )
        except AgentError as exc:
            raise_agent_error(exc.code, exc.message, exc.status)
        request.app.state.registry.invalidate_core_health(core)
        return {"success": True, "result": result}

    @router.post("/enable")
    async def core_enable(request: Request, driver=Depends(get_driver)):
        try:
            result = await maybe_await(driver.enable())
            request.app.state.registry.invalidate_core_health(core)
            return {"success": True, "result": result}
        except AgentError as exc:
            raise_agent_error(exc.code, exc.message, exc.status)

    @router.post("/disable")
    async def core_disable(request: Request, driver=Depends(get_driver)):
        try:
            result = await maybe_await(driver.disable())
            request.app.state.registry.invalidate_core_health(core)
            return {"success": True, "result": result}
        except AgentError as exc:
            raise_agent_error(exc.code, exc.message, exc.status)

    @router.post("/restart")
    async def core_restart(request: Request, driver=Depends(get_driver)):
        try:
            result = await maybe_await(driver.restart())
            request.app.state.registry.invalidate_core_health(core)
            return {"success": True, "result": result}
        except AgentError as exc:
            raise_agent_error(exc.code, exc.message, exc.status)

    @router.get("/errors")
    async def core_errors(
        limit: int = Query(40, ge=1, le=200),
        level: str | None = Query(None),
        errors: CoreErrorLog = Depends(get_errors),
    ):
        return {"success": True, "core": core, "errors": errors.list(core, limit, level)}
