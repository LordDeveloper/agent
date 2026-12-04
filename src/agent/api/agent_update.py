import asyncio
import sys
from pathlib import Path

from fastapi import APIRouter, Request

from agent import __version__
from agent.errors import AgentError, raise_agent_error
from agent.ops import run_cmd, which
from agent.update import fetch_latest_release, resolve_asset_name, resolve_token, version_is_newer

router = APIRouter(prefix="/agent/update", tags=["agent"])
UNIT = "agent-binary-update.service"
BINARY = Path("/opt/agent/bin/agent")


def _supports_update() -> bool:
    return (
        getattr(sys, "frozen", False)
        and Path(sys.executable).resolve() == BINARY.resolve()
        and BINARY.is_file()
        and bool(which("systemd-run") and which("systemctl"))
    )


async def _update_state() -> str:
    result = await run_cmd(
        ["systemctl", "show", UNIT, "--property=ActiveState", "--value"],
        check=False,
        timeout=4,
    )
    state = result.stdout.strip()
    if state in {"activating", "active", "deactivating", "reloading"}:
        return "running"
    return "failed" if state == "failed" else "idle"


@router.get("")
async def agent_update_status(request: Request, check: bool = True):
    supported = _supports_update()
    state = await _update_state() if supported else "idle"
    latest_version = None
    check_failed = False
    if check and state != "running":
        try:
            async with asyncio.timeout(12):
                asset = await asyncio.to_thread(resolve_asset_name)
                release = await fetch_latest_release(token=resolve_token(), asset_name=asset, timeout=8)
                latest_version = release.version
        except (AgentError, OSError, TimeoutError, ValueError):
            check_failed = True

    return {
        "success": True,
        "installed_version": __version__,
        "latest_version": latest_version,
        "update_available": bool(latest_version and version_is_newer(latest_version, __version__)),
        "update_supported": supported,
        "can_update": supported and getattr(request.state, "host_authenticated", False),
        "check_failed": check_failed,
        "state": state,
    }


@router.post("", status_code=202)
async def schedule_agent_update(request: Request):
    # Scoped API tokens may manage their own resources, not the host binary.
    if not getattr(request.state, "host_authenticated", False):
        raise_agent_error("FORBIDDEN", "Host credentials are required to update Agent", 403)
    if not _supports_update():
        raise_agent_error("UNSUPPORTED_CAPABILITY", "Agent update requires a packaged systemd installation")
    state = await _update_state()
    if state == "running":
        return {"success": True, "state": "running"}
    if state == "failed":
        await run_cmd(["systemctl", "reset-failed", UNIT], check=False, timeout=4)

    # A host-wide transient unit survives restarts of both API and worker.
    result = await run_cmd(
        [
            "systemd-run", "--no-block", f"--unit={UNIT}", "--property=Type=oneshot",
            "--property=TimeoutStartSec=10min", str(BINARY), "update",
        ],
        check=False,
        timeout=5,
    )
    if result.returncode != 0 and await _update_state() != "running":
        raise_agent_error("UPDATE_START_FAILED", "Could not start the Agent update service", 503)

    return {"success": True, "state": "running"}
