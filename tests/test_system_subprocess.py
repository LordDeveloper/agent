import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agent.asyncutil import run_sync
from agent.ops import _apt_install
from agent.support import process


def test_frozen_child_environment_restores_original_or_removes_override(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", str(tmp_path))
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/opt/system")
    monkeypatch.setenv("AGENT_SAMPLE_VAR", "preserved")

    child = process.system_subprocess_env("/usr/bin/apt-get")
    assert child["LD_LIBRARY_PATH"] == "/opt/system"
    assert child["AGENT_SAMPLE_VAR"] == "preserved"
    assert os.environ["LD_LIBRARY_PATH"] == str(tmp_path)
    assert process.system_subprocess_env("/usr/bin/apt-get", {"LD_LIBRARY_PATH": "/custom"}) == {
        "LD_LIBRARY_PATH": "/custom"
    }
    assert process.system_subprocess_env(str(tmp_path / "bundled-tool")) is None

    monkeypatch.delenv("LD_LIBRARY_PATH_ORIG")
    assert "LD_LIBRARY_PATH" not in process.system_subprocess_env("/usr/bin/apt-get")


@pytest.mark.asyncio
async def test_real_sync_and_async_children_use_clean_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", str(tmp_path))
    monkeypatch.delenv("LD_LIBRARY_PATH_ORIG", raising=False)
    args = [sys.executable, "-c", "import os; print(os.environ.get('LD_LIBRARY_PATH', 'clean'))"]
    sync = subprocess.run(args, env=process.system_subprocess_env(args[0]), capture_output=True, text=True, check=True)
    assert sync.stdout.strip() == "clean"
    assert (await process.run(args, check=True)).stdout.strip() == "clean"
    assert (await process.run_exit(args, check=True)).stdout.strip() == "clean"


@pytest.mark.asyncio
async def test_l2tp_package_install_uses_clean_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path / "bundle"), raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", str(tmp_path / "bundle"))
    monkeypatch.delenv("LD_LIBRARY_PATH_ORIG", raising=False)
    apt = Path(tmp_path / "apt-get")
    apt.write_text('#!/bin/sh\n[ -z "${LD_LIBRARY_PATH:-}" ] || exit 6\nprintf "%s\\n" "$*"\n')
    apt.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    assert await _apt_install(["strongswan", "xl2tpd"]) == "install -y strongswan xl2tpd"


def test_run_sync_does_not_chain_missing_loop_error():
    async def fail():
        raise ValueError("actual failure")

    with pytest.raises(ValueError) as error:
        run_sync(fail())
    assert error.value.__context__ is None


@pytest.mark.asyncio
async def test_run_sync_rejects_blocking_the_running_loop():
    with pytest.raises(RuntimeError, match="Await the coroutine"):
        run_sync(asyncio.sleep(0))
