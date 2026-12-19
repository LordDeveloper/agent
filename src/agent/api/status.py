from fastapi import APIRouter, Request, Query
from typing import Literal

from agent.support.bandwidth import read_status
from agent.support.sysstatus import collect_system_status

router = APIRouter(tags=["status"])


@router.get("/status/routing")
async def status_routing(
    request: Request,
    core: Literal["wireguard", "amnezia", "l2tp", "openvpn", "xray"] | None = Query(None),
    client_id: str | None = Query(None),
):
    from agent.auth_scope import row_visible
    from agent.support.egress_tasks import get_scheduler

    if core == "xray":
        from agent.support.client_routing import public_status
        return await public_status(request.app.state.settings.data_dir, client_id)

    scheduler = get_scheduler()
    if scheduler is None:
        return {"success": True, "status": "not_required", "tasks": []}
    status = scheduler.status_for([client_id] if client_id else None, core=core)
    tasks = [dict(row) for row in scheduler._tasks.values()
             if (core is None or row.get("core") == core)
             and row_visible(str(row.get("core") or "wireguard"), row.get("scope"))
             and (not client_id or row.get("client_id") in {client_id, "*"})]
    return {"success": True, "status": status, "tasks": tasks, "generation": scheduler.generation}


@router.get("/status/sys")
async def status_sys():
    """Current host CPU, memory, disk, bandwidth, and agent process metrics.

    Mounted at ``/api/v1/status/sys`` behind the same bearer/basic auth as the
    rest of the agent API. Rates are counter deltas; the first sample leaves
    them null.
    """
    payload = await collect_system_status()
    return {"success": True, **payload}


@router.get("/status/bandwidth-limits")
async def status_bandwidth_limits(request: Request):
    """Configured subscription rates and the last kernel reconcile result."""
    data_dir = request.app.state.settings.data_dir
    return {"success": True, **read_status(data_dir)}
