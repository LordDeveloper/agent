from __future__ import annotations

import asyncio
import inspect
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Callable
from typing import Any

from agent.asyncutil import read_deadline
from agent.errors import AgentError
from agent.runtime import RuntimeTrace, command_span_name


def which(cmd: str) -> str | None:
    return shutil.which(cmd)


def system_subprocess_env(
    executable: str, env: dict[str, str] | None = None,
) -> dict[str, str] | None:
    """Undo the frozen loader override for system tools and their descendants."""
    bundle = getattr(sys, "_MEIPASS", None)
    if os.name != "posix" or not bundle:
        return env
    bundle_path = os.path.realpath(bundle)
    search_path = env.get("PATH", os.defpath) if env is not None else None
    target = executable if os.path.dirname(executable) else (shutil.which(executable, path=search_path) or executable)
    if os.path.commonpath((bundle_path, os.path.realpath(target))) == bundle_path:
        return env
    child = dict(os.environ if env is None else env)
    if env is not None and child.get("LD_LIBRARY_PATH") != os.environ.get("LD_LIBRARY_PATH"):
        return child
    original = child.get("LD_LIBRARY_PATH_ORIG", os.environ.get("LD_LIBRARY_PATH_ORIG"))
    if original is None:
        child.pop("LD_LIBRARY_PATH", None)
    else:
        child["LD_LIBRARY_PATH"] = original
    return child


async def _stop_process(proc: asyncio.subprocess.Process, *, kill_group: bool = False) -> None:
    """Kill a timed-out or cancelled child. A race with an already-exited pid is not an error.

    ``kill_group`` is for ``run_exit`` children started in their own session.
    ``wg-quick`` / ``awg-quick`` spawn a tunnel daemon; killing only the parent
    on timeout leaves that daemon half-started. The group is killed only when
    the child is still the leader (it has not exited). A successful exit does
    not call this, so a daemon that already detached keeps running.
    """
    if proc.returncode is not None:
        return
    if kill_group and os.name != "nt" and proc.pid:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except (PermissionError, OSError):
            try:
                proc.kill()
            except ProcessLookupError:
                return
    else:
        try:
            proc.kill()
        except ProcessLookupError:
            return
    try:
        await proc.wait()
    except ProcessLookupError:
        return


def _drain_cancellation() -> None:
    """Allow cleanup awaits after this task has already been cancelled.

    Python 3.11 keeps a cancellation counter. Catching ``CancelledError`` does
    not always clear it, so the next ``await`` (the kill) is cancelled too and
    the child keeps running.
    """
    current = asyncio.current_task()
    uncancel = getattr(current, "uncancel", None) if current is not None else None
    if not callable(uncancel):
        return
    while uncancel():
        pass


async def _abort_process(proc: asyncio.subprocess.Process, *, kill_group: bool = False) -> None:
    """Finish process cleanup even when the awaiting task is already cancelled.

    The inner task is kept alive across ``CancelledError``. A bare
    ``asyncio.shield(coroutine)`` can be collected before the kill runs.
    """
    task = asyncio.create_task(_stop_process(proc, kill_group=kill_group))
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        await task
        raise


async def _collect_output(proc: asyncio.subprocess.Process) -> tuple[bytes, bytes]:
    """Read leftover pipes after the child disappeared mid-communicate."""
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=2)
    except (asyncio.TimeoutError, ProcessLookupError):
        stdout_b, stderr_b = b"", b""
    return stdout_b or b"", stderr_b or b""


def _bounded_timeout(timeout: float) -> float:
    """A panel read must not leave a child running after the handler should have answered."""
    budget = read_deadline.get()
    if budget is None or budget <= 0:
        return timeout
    return min(timeout, budget)


async def run(
    args: list[str],
    *,
    check: bool = False,
    timeout: float = 30,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess without blocking the event loop."""
    timeout = _bounded_timeout(timeout)
    with RuntimeTrace.span(command_span_name(args)):
        proc: asyncio.subprocess.Process | None = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdin=asyncio.subprocess.PIPE if input_text is not None else None,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=system_subprocess_env(args[0], env),
            )
        except FileNotFoundError:
            raise
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(None if input_text is None else input_text.encode()),
                timeout=timeout,
            )
        except asyncio.TimeoutError as exc:
            await _abort_process(proc)
            raise subprocess.TimeoutExpired(args, timeout) from exc
        except asyncio.CancelledError:
            _drain_cancellation()
            if proc is not None and proc.returncode is None:
                await _abort_process(proc)
            raise
        except ProcessLookupError:
            stdout_b, stderr_b = await _collect_output(proc)

        result = subprocess.CompletedProcess(
            args,
            int(proc.returncode or 0),
            stdout=(stdout_b or b"").decode(errors="replace"),
            stderr=(stderr_b or b"").decode(errors="replace"),
        )
        if check and result.returncode != 0:
            raise subprocess.CalledProcessError(
                result.returncode,
                args,
                output=result.stdout,
                stderr=result.stderr,
            )
        return result


async def run_exit(
    args: list[str],
    *,
    check: bool = False,
    timeout: float = 30,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Wait until the direct child exits, even if it daemonizes a grandchild.

    ``run()`` uses ``communicate()``, which waits for every writer of the
    stdout/stderr pipes to close. ``awg-quick up`` starts ``amneziawg-go`` and
    that daemon inherits the pipes, so a successful up never reaches EOF and
    the agent reports ``TimeoutExpired`` after 30 seconds. Temp files are not
    pipes: ``wait()`` returns when ``awg-quick`` / ``wg-quick`` itself exits.
    """
    timeout = _bounded_timeout(timeout)
    with RuntimeTrace.span(command_span_name(args)):
        stdout_file = tempfile.TemporaryFile()
        stderr_file = tempfile.TemporaryFile()
        proc: asyncio.subprocess.Process | None = None
        try:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *args,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    env=system_subprocess_env(args[0], env),
                    # Own session so a timeout can kill wg-quick and the tunnel
                    # process it has not detached yet. Windows has no killpg.
                    start_new_session=os.name != "nt",
                )
            except FileNotFoundError:
                raise
            try:
                await asyncio.wait_for(proc.wait(), timeout=timeout)
            except asyncio.TimeoutError as exc:
                await _abort_process(proc, kill_group=True)
                raise subprocess.TimeoutExpired(args, timeout) from exc
            except asyncio.CancelledError:
                _drain_cancellation()
                if proc is not None and proc.returncode is None:
                    await _abort_process(proc, kill_group=True)
                raise
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout = stdout_file.read().decode(errors="replace")
            stderr = stderr_file.read().decode(errors="replace")
        finally:
            stdout_file.close()
            stderr_file.close()

        result = subprocess.CompletedProcess(
            args,
            int(proc.returncode or 0),
            stdout=stdout,
            stderr=stderr,
        )
        if check and result.returncode != 0:
            raise subprocess.CalledProcessError(
                result.returncode,
                args,
                output=result.stdout,
                stderr=result.stderr,
            )
        return result


def _call_runner(runner: Callable[..., Any], args: list[str], kwargs: dict[str, Any]) -> Any:
    """Pass only the kwargs the runner actually accepts.

    Test doubles often take ``(args,)`` or ``(args, timeout=)``. Production
    ``run()`` also takes ``check``. Filtering keeps both working.
    """
    try:
        signature = inspect.signature(runner)
    except (TypeError, ValueError):
        return runner(args, **kwargs)
    parameters = signature.parameters
    if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in parameters.values()):
        return runner(args, **kwargs)
    accepted = {key: value for key, value in kwargs.items() if key in parameters}
    return runner(args, **accepted)


async def execute(
    runner: Callable[..., Any] | None,
    args: list[str],
    **kwargs: Any,
) -> subprocess.CompletedProcess[str]:
    """Native async subprocess, or an injected sync/async test runner."""
    if runner is None:
        return await run(args, **kwargs)
    result = _call_runner(runner, args, kwargs)
    if inspect.isawaitable(result):
        return await result
    return result


async def run_dump(
    runner: Callable[..., Any] | None,
    args: list[str],
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run a command and return {ok, stdout, stderr, returncode} without raising."""
    try:
        result = await execute(runner, args, timeout=timeout, check=False)
    except TypeError:
        result = await execute(runner, args, check=False)
    except Exception as exc:
        return {"ok": False, "stdout": "", "stderr": str(exc), "returncode": -1}
    returncode = int(getattr(result, "returncode", 1))
    return {
        "ok": returncode == 0,
        "stdout": str(getattr(result, "stdout", "") or ""),
        "stderr": str(getattr(result, "stderr", "") or ""),
        "returncode": returncode,
    }


async def systemctl(action: str, unit: str) -> dict[str, Any]:
    if not which("systemctl"):
        raise AgentError("UNSUPPORTED_CAPABILITY", "systemctl not available", 400)
    result = await run(["systemctl", action, unit], check=False, timeout=60)
    return {
        "action": action,
        "unit": unit,
        "ok": result.returncode == 0,
        "stdout": (result.stdout or "").strip(),
        "stderr": (result.stderr or "").strip(),
    }


async def service_is_active(unit: str) -> bool:
    if not which("systemctl"):
        return False
    result = await run(["systemctl", "is-active", unit], check=False, timeout=5)
    return (result.stdout or "").strip() == "active"
