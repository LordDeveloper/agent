from subprocess import CompletedProcess
from types import SimpleNamespace
from unittest.mock import AsyncMock

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from agent.api import agent_update
from agent.auth import verify_auth


def test_update_requires_host_credentials_and_runs_fixed_command(monkeypatch):
    app = FastAPI()
    app.state.settings = SimpleNamespace(auth_token="host-token", auth_username="", auth_password="")
    app.state.store = SimpleNamespace(scope_for_token=AsyncMock(return_value="tenant"))
    app.include_router(agent_update.router, dependencies=[Depends(verify_auth)])
    client = TestClient(app)

    monkeypatch.setattr(agent_update, "_supports_update", lambda: True)
    state = AsyncMock(return_value="idle")
    monkeypatch.setattr(agent_update, "_update_state", state)
    run = AsyncMock(return_value=CompletedProcess([], 0, "", ""))
    monkeypatch.setattr(agent_update, "run_cmd", run)

    scoped = {"Authorization": "Bearer tenant-token"}
    host = {"Authorization": "Bearer host-token"}
    assert client.post("/agent/update", headers=scoped).status_code == 403
    run.assert_not_called()

    result = client.post("/agent/update", headers=host, json={"repo": "untrusted", "force": True})
    assert result.status_code == 202
    assert result.json()["state"] == "running"
    command = run.call_args.args[0]
    assert command[:2] == ["systemd-run", "--no-block"]
    assert command[-2:] == [str(agent_update.BINARY), "update"]

    run.reset_mock()
    state.return_value = "running"
    assert client.post("/agent/update", headers=host).status_code == 202
    run.assert_not_called()
