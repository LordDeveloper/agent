"""Background policy routing for WireGuard, AmneziaWG, L2TP and OpenVPN.

Peer creation stays on the request. This worker applies ip rules and exit
routes afterward. It re-reads the store when it runs, so a delayed job cannot
rebuild routes for a peer that was deleted or disabled, and an older plan
cannot overwrite a newer one.
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import time
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from agent.asyncutil import wait_signal
from agent.auth_scope import DEFAULT_SCOPE, current_scope, row_visible
from agent.logutil import get_logger

log = get_logger("egress")

_scheduler: EgressScheduler | None = None
ROUTING_CORES = frozenset({"wireguard", "amnezia", "l2tp", "openvpn"})
_in_routing_worker: ContextVar[bool] = ContextVar("in_routing_worker", default=False)


def ensure_routing_applied(core: str, report: Any) -> None:
    if isinstance(report, dict) and (report.get("ok") is False or report.get("deferred", 0)):
        raise RuntimeError(f"Routing for {core} is not applied: {report.get('reason') or 'kernel verification or exit availability failed'}")


class EgressScheduler:
    def __init__(self, registry: Any, data_dir: str | Path, *, retry_delay: float | None = None) -> None:
        self.registry = registry
        self.data_dir = Path(data_dir)
        self.retry_delay = retry_delay
        self.generation = 0
        self._wake = asyncio.Event()
        self._tasks: dict[str, dict[str, Any]] = {}
        self._plans: dict[str, dict[str, Any]] = {}
        self._drops: dict[str, set[str]] = {}
        self._core_locks: dict[str, asyncio.Lock] = {}
        self._disk_mtime = 0
        self._queue_locked = False
        with self._locked():
            self._load()
            self._remember_disk()

    def _path(self) -> Path:
        return self.data_dir / "egress" / "tasks.json"

    def _load(self) -> None:
        path = self._path()
        if not path.is_file():
            return
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(payload, dict):
            return
        rows = payload.get("tasks")
        if isinstance(rows, dict):
            self._tasks = {
                f"{value.get('core') or 'wireguard'}:{value.get('scope') or DEFAULT_SCOPE}:{value.get('client_id') or key}": value
                for key, value in rows.items() if isinstance(value, dict)
            }
        self.generation = int(payload.get("generation") or 0)
        plans = payload.get("plans")
        self._plans = {}
        self._drops = {}
        if isinstance(plans, dict):
            for core, plan in plans.items():
                if not isinstance(plan, dict):
                    continue
                ids = plan.get("only_ids")
                self._plans[core] = {
                    "only_ids": set(ids) if isinstance(ids, list) else None,
                    "restart_ids": list(plan.get("restart_ids") or []),
                }
                self._drops[core] = set(plan.get("drop_keys") or [])
        for row in self._tasks.values():
            if row.get("status") in {"queued", "running"}:
                self._plans.setdefault(str(row.get("core") or "wireguard"), {"only_ids": None})

    @contextmanager
    def _locked(self):
        if self._queue_locked:
            yield
            return
        path = self._path().with_suffix(".lock")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self._queue_locked = True
            try:
                yield
            finally:
                self._queue_locked = False
                fcntl.flock(lock, fcntl.LOCK_UN)

    def _save(self) -> None:
        with self._locked():
            self._save_locked()

    def _save_locked(self) -> None:
        # A request can enqueue while the worker awaits kernel I/O. Preserve
        # its newer generation rather than overwriting it with completion.
        tasks, plans, drops, generation = self._tasks, self._plans, self._drops, self.generation
        if self.reload_from_disk():
            if self.generation > generation:
                for key, row in tasks.items():
                    latest = self._tasks.get(key)
                    if latest is not None and latest.get("generation") == row.get("generation"):
                        self._tasks[key] = row
                self._wake.set()
            else:
                self._tasks, self._plans, self._drops, self.generation = tasks, plans, drops, generation
        path = self._path()
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(
            json.dumps({"generation": self.generation, "tasks": self._tasks, "plans": {
                core: {"only_ids": sorted(plan["only_ids"]) if isinstance(plan.get("only_ids"), set) else None,
                       "restart_ids": list(plan.get("restart_ids") or []),
                       "drop_keys": sorted(self._drops.get(core) or [])}
                for core, plan in self._plans.items()
            }}, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        temporary.replace(path)
        self._remember_disk()

    def _remember_disk(self) -> None:
        path = self._path()
        try:
            self._disk_mtime = path.stat().st_mtime_ns if path.is_file() else 0
        except OSError:
            self._disk_mtime = 0

    def reload_from_disk(self) -> bool:
        """Pick up status written by the other process (API or worker)."""
        path = self._path()
        try:
            mtime = path.stat().st_mtime_ns if path.is_file() else 0
        except OSError:
            return False
        if mtime == self._disk_mtime:
            return False
        self._load()
        self._disk_mtime = mtime
        return True

    def wake_from_disk(self) -> bool:
        """Consume API queue changes without enqueueing our own status writes."""
        if not self.reload_from_disk():
            return False
        cores = {
            str(row.get("core") or "") for row in self._tasks.values()
            if row.get("status") == "queued"
        } & ROUTING_CORES
        for core in cores:
            self._plans.setdefault(core, {"only_ids": None})
        if cores:
            self._wake.set()
        return bool(cores)

    def _lock(self, core: str) -> asyncio.Lock:
        lock = self._core_locks.get(core)
        if lock is None:
            lock = asyncio.Lock()
            self._core_locks[core] = lock
        return lock

    def enqueue(
        self,
        core: str,
        *client_ids: Any,
        only_ids: set[str] | None = None,
        drop_keys: list[str] | None = None,
        restart_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        with self._locked():
            return self._enqueue_locked(core, *client_ids, only_ids=only_ids, drop_keys=drop_keys, restart_ids=restart_ids)

    def _enqueue_locked(self, core, *client_ids, only_ids=None, drop_keys=None, restart_ids=None):
        self.reload_from_disk()
        self.generation += 1
        now = time.time()
        core_name = str(core or "").strip() or "wireguard"
        previous = self._plans.get(core_name)
        ids_plan = None if only_ids is None else {str(item) for item in only_ids}
        if previous is not None:
            old_ids = previous.get("only_ids")
            ids_plan = None if old_ids is None or ids_plan is None else old_ids | ids_plan
        self._plans[core_name] = {
            "only_ids": ids_plan,
            "restart_ids": sorted(set((previous or {}).get("restart_ids") or []) | set(restart_ids or [])),
        }
        if drop_keys:
            self._drops.setdefault(core_name, set()).update(str(item) for item in drop_keys if item)
        ids = [str(item) for item in client_ids if item] or ["*"]
        record: dict[str, Any] | None = None
        for cid in ids:
            task_key = f"{core_name}:{current_scope()}:{cid}"
            current = self._tasks.get(task_key)
            if current and current.get("status") == "queued":
                current["generation"] = self.generation
                current["updated_at"] = now
                current["core"] = core_name
                record = current
                continue
            record = {
                "task_type": "routing",
                "client_id": cid,
                "core": core_name,
                "scope": current_scope(),
                "status": "queued",
                "retries": 0,
                "duration_ms": None,
                "last_error": None,
                "generation": self.generation,
                "created_at": (current or {}).get("created_at") or now,
                "updated_at": now,
            }
            self._tasks[task_key] = record
        self._save()
        self._wake.set()
        log.info("routing task queued core=%s clients=%s generation=%s", core_name, ",".join(ids), self.generation)
        return {"status": "queued", "generation": self.generation, "task": record}

    def status_for(self, client_ids: list[str] | None = None, *, core: str | None = None) -> str:
        self.reload_from_disk()
        ids = [item for item in (client_ids or []) if item]
        rows = [row for row in self._tasks.values()
                if (core is None or row.get("core") == core)
                and row_visible(str(row.get("core") or "wireguard"), row.get("scope"))
                and (not ids or str(row.get("client_id")) in ids or row.get("client_id") == "*")]
        statuses = [str(row.get("status")) for row in rows if isinstance(row, dict)]
        if "running" in statuses:
            return "running"
        if "queued" in statuses or "pending" in statuses:
            return "pending"
        if "failed" in statuses:
            return "failed"
        if "completed" in statuses:
            return "completed"
        return "not_required"

    def requeue_unfinished(self) -> int:
        restored = 0
        now = time.time()
        for row in self._tasks.values():
            if row.get("status") in {"queued", "running"}:
                row["status"] = "queued"
                row["updated_at"] = now
                restored += 1
        if restored:
            self._save()
            self._wake.set()
        return restored

    async def _apply(self, core: str, only_ids: set[str] | None, drop_keys: list[str], restart_ids: list[str] | None = None) -> None:
        driver = self.registry.get(core)
        apply = getattr(driver, "_apply_peer_egress", None)
        if apply is None:
            raise RuntimeError(f"Core {core} has no background routing handler")
        rows = None
        if only_ids is not None and core in {"wireguard", "amnezia"}:
            listed = await driver.list_interfaces()
            rows = [row for row in listed if str((row or {}).get("id")) in only_ids]
        async with self._lock(core):
            token = _in_routing_worker.set(True)
            try:
                if restart_ids and core == "openvpn":
                    await driver._apply_pool_changes(restart_ids)
                report = await apply(rows, drop_keys=drop_keys or None)
                ensure_routing_applied(core, report)
            finally:
                _in_routing_worker.reset(token)

    async def _run(self) -> None:
        started = self.generation
        plans = {core: dict(plan) for core, plan in self._plans.items()}
        drops = {core: set(keys) for core, keys in self._drops.items()}
        if self.generation != started:
            return
        for core, plan in plans.items():
            if self.generation != started:
                return
            only_ids = plan.get("only_ids")
            await self._apply(core, only_ids if isinstance(only_ids, set) else None,
                              list(drops.get(core) or []), list(plan.get("restart_ids") or []))
        if self.generation != started:
            return
        for core, keys in drops.items():
            pending = self._drops.get(core)
            if pending is not None:
                pending.difference_update(keys)
        for core in plans:
            self._plans.pop(core, None)

    async def serve(self, stop: asyncio.Event) -> None:
        restored = self.requeue_unfinished()
        if restored:
            log.info("routing recovered unfinished tasks=%s", restored)
        enabled = []
        try:
            enabled = [key for key, _driver in self.registry.enabled_drivers() if key in ROUTING_CORES]
        except Exception:
            enabled = []
        for core in enabled:
            self.enqueue(core)
        while not stop.is_set():
            signal = await wait_signal(self._wake, stop, 60)
            if signal == "stop":
                break
            if signal == "timeout":
                for core in enabled:
                    self.enqueue(core)
                continue
            await self._drain(stop)

    async def _drain(self, stop: asyncio.Event) -> None:
        while self._wake.is_set() and not stop.is_set():
            self._wake.clear()
            generation = self.generation
            started = time.perf_counter()
            self._mark(generation, "running")
            try:
                await asyncio.wait_for(self._run(), timeout=90)
            except Exception as exc:
                duration = int((time.perf_counter() - started) * 1000)
                self._mark(generation, "failed", duration, str(exc))
                log.exception("routing task failed duration_ms=%s", duration)
                if self.generation == generation and not stop.is_set():
                    await self._retry(generation, stop)
                continue
            duration = int((time.perf_counter() - started) * 1000)
            if self.generation != generation or self._wake.is_set():
                log.info("routing task superseded duration_ms=%s generation=%s", duration, generation)
                self._wake.set()
                continue
            self._mark(generation, "completed", duration, None)
            log.info("routing task completed duration_ms=%s generation=%s", duration, generation)

    async def _retry(self, generation: int, stop: asyncio.Event) -> None:
        retries = 0
        for item in self._tasks.values():
            if item.get("generation") == generation:
                retries = max(retries, int(item.get("retries") or 0))
        if retries >= 3:
            return
        delay = self.retry_delay if self.retry_delay is not None else float(2 ** retries)
        now = time.time()
        for item in self._tasks.values():
            if item.get("generation") == generation and item.get("status") == "failed":
                item["retries"] = retries + 1
                item["status"] = "queued"
                item["updated_at"] = now
        self._save()
        try:
            await asyncio.wait_for(stop.wait(), timeout=delay)
            return
        except asyncio.TimeoutError:
            pass
        if self.generation == generation:
            self._wake.set()

    def _mark(self, generation: int, status: str, duration: int | None = None, error: str | None = None) -> None:
        now = time.time()
        for item in self._tasks.values():
            current = str(item.get("status") or "")
            if status == "running" and current != "queued":
                # A later full-core reconcile also retries older failed work
                # for that core; otherwise its public status stays failed
                # forever even after the desired routes have been applied.
                if current != "failed" or item.get("core") not in self._plans:
                    continue
            if status in {"completed", "failed"} and current != "running":
                continue
            if int(item.get("generation") or 0) > generation:
                continue
            item["status"] = status
            item["updated_at"] = now
            if duration is not None:
                item["duration_ms"] = duration
            if status in {"completed", "failed"}:
                item["last_error"] = error
        self._save()


def get_scheduler() -> EgressScheduler | None:
    return _scheduler


def configure_egress(registry: Any, data_dir: str | Path) -> EgressScheduler:
    global _scheduler
    _scheduler = EgressScheduler(registry, data_dir)
    return _scheduler


def reset_egress_for_tests() -> None:
    global _scheduler
    _scheduler = None


def schedule_egress(
    core: str,
    *client_ids: Any,
    only_ids: set[str] | None = None,
    drop_keys: list[str] | None = None,
    restart_ids: list[str] | None = None,
) -> dict[str, Any] | None:
    scheduler = _scheduler
    if scheduler is None or _in_routing_worker.get():
        return None
    return scheduler.enqueue(core, *client_ids, only_ids=only_ids, drop_keys=drop_keys, restart_ids=restart_ids)


def routing_status(client_ids: list[Any] | None = None, *, core: str | None = None) -> str:
    scheduler = _scheduler
    if scheduler is None:
        return "not_required"
    return scheduler.status_for([str(item) for item in (client_ids or []) if item], core=core)


def describe_routing(client_id: Any, *, verified: bool | None) -> dict[str, Any]:
    """Task state and kernel verification stay separate. Pending is not active."""
    task = routing_status([client_id] if client_id else [])
    if task == "running":
        status = "installing"
    elif task in {"queued", "pending"}:
        status = "pending"
    elif task == "failed" and verified is not True:
        status = "error"
    elif verified is True and task not in {"queued", "running", "pending"}:
        status = "active"
    elif verified is False:
        status = "error"
    else:
        status = "not_required" if task == "not_required" else task
    return {"status": status, "verified": verified, "task_status": task}


def tunnel_provisioning(payload: dict[str, Any], *client_ids: Any, peer_field: str = "wireguard_peer") -> dict[str, Any]:
    """Essential peer provisioning is already finished. Routing and bandwidth are not."""
    from agent.support.bandwidth import get_manager

    bandwidth = "not_required"
    manager = get_manager()
    if manager is not None:
        bandwidth = manager.bandwidth_status([str(item) for item in client_ids if item])
    routing = routing_status(list(client_ids))
    return {
        **payload,
        "data_status": "completed",
        "provisioning_status": routing if routing in {"pending", "running", "failed"} else "completed",
        "background_tasks": {"routing": routing, "bandwidth": bandwidth},
        "provisioning": {peer_field: "completed"},
        "routing": {"status": routing},
        "bandwidth": {"status": bandwidth},
    }


async def egress_reconcile_loop(registry: Any, settings: Any, stop: asyncio.Event) -> None:
    if get_scheduler() is None:
        configure_egress(registry, settings.data_dir)
    scheduler = get_scheduler()
    if scheduler is None:
        return
    await scheduler.serve(stop)
