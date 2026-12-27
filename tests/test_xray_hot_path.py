import asyncio
import os
import time

import pytest
from fastapi.testclient import TestClient

from agent.main import create_app
from tests.fake_xray import FakeXrayHttpClient


def _clear_env() -> None:
    for key in list(os.environ):
        if key.startswith(("LISTEN", "AUTH_", "DATA_DIR", "DB_PATH", "ENABLED_CORES", "XRAY_", "ENV_FILE")) or key in {
            "LISTEN",
            "DATA_DIR",
            "DB_PATH",
            "ENABLED_CORES",
            "ENV_FILE",
        }:
            os.environ.pop(key, None)


def _sample_inbound(inbound_id: int = 1, port: int = 443) -> dict:
    return {
        "id": inbound_id,
        "port": port,
        "listen": "0.0.0.0",
        "protocol": "vless",
        "streamSettings": {"network": "tcp", "security": "none"},
        "settings": {"decryption": "none", "clients": []},
        "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
    }


@pytest.fixture()
def fake_xray(monkeypatch):
    fake = FakeXrayHttpClient()
    monkeypatch.setattr("agent.drivers.xray.XrayHttpClient", lambda settings, transport=None: fake)
    return fake


@pytest.fixture()
def client(tmp_path, fake_xray):
    _clear_env()
    env = tmp_path / ".env"
    data = tmp_path / "data"
    env.write_text(
        "\n".join(
            [
                "LISTEN=127.0.0.1:18443",
                "AUTH_TOKEN=dev-token",
                f"DATA_DIR={data.as_posix()}",
                "ENABLED_CORES=xray",
                "XRAY_API_BASE=http://127.0.0.1:8080",
                "XRAY_BINARY=/usr/local/bin/xray",
                f"XRAY_CONFIG={(tmp_path / 'xray-config.json').as_posix()}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    with TestClient(create_app(str(env))) as test_client:
        yield test_client
    _clear_env()


def test_get_inbound_can_skip_live_user_dump(client: TestClient, fake_xray: FakeXrayHttpClient):
    headers = {"Authorization": "Bearer dev-token"}
    assert client.post("/api/v1/cores/xray/inbounds", headers=headers, json=_sample_inbound(1644, 443)).status_code == 200
    fake_xray.add_users(
        "inbound-1644",
        [{"id": "00000000-0000-0000-0000-000000000001", "email": "seed@x"}],
        protocol="vless",
    )

    calls: list[tuple[str, str | None]] = []
    real = fake_xray.list_users

    def tracked(tag: str, email: str | None = None):
        calls.append((tag, email))
        return real(tag, email)

    fake_xray.list_users = tracked  # type: ignore[method-assign]

    light = client.get("/api/v1/cores/xray/inbounds/1644?include_clients=false", headers=headers)
    assert light.status_code == 200
    inbound = light.json()["inbound"]
    assert inbound.get("clients") in (None, []) or inbound.get("settings", {}).get("clients") == []
    assert calls == []


def test_format_refresh_does_not_dump_every_user(client: TestClient, fake_xray: FakeXrayHttpClient):
    headers = {"Authorization": "Bearer dev-token"}
    assert client.post("/api/v1/cores/xray/inbounds", headers=headers, json=_sample_inbound(28, 443)).status_code == 200
    fake_xray.add_users(
        "inbound-28",
        [
            {"id": "00000000-0000-0000-0000-000000000001", "email": "a@x"},
            {"id": "00000000-0000-0000-0000-000000000002", "email": "b@x"},
        ],
        protocol="vless",
    )

    calls: list[tuple[str, str | None]] = []
    real = fake_xray.list_users

    def tracked(tag: str, email: str | None = None):
        calls.append((tag, email))
        return real(tag, email)

    fake_xray.list_users = tracked  # type: ignore[method-assign]

    body = {
        "protocol": "vless",
        "port": 443,
        "listen": "0.0.0.0",
        "settings": {"decryption": "none"},
        "streamSettings": {"network": "tcp", "security": "reality"},
        "preserve_clients": True,
        "reset_clients": False,
    }
    refreshed = client.post("/api/v1/cores/xray/inbounds/28/refresh", headers=headers, json=body)
    assert refreshed.status_code == 200, refreshed.text
    updated = client.put("/api/v1/cores/xray/inbounds/28", headers=headers, json=body)
    assert updated.status_code == 200, updated.text
    assert calls == []
    kept = real("inbound-28")
    assert {row["email"] for row in kept} == {"a@x", "b@x"}


def test_client_get_does_not_list_every_user(client: TestClient, fake_xray: FakeXrayHttpClient):
    headers = {"Authorization": "Bearer dev-token"}
    assert client.post("/api/v1/cores/xray/inbounds", headers=headers, json=_sample_inbound(1644, 8443)).status_code == 200
    uuid = "8f04f83b-cde1-4089-b0a5-ae7f082b34fe"
    created = client.post(
        "/api/v1/cores/xray/inbounds/1644/clients/batch",
        headers=headers,
        json={"mode": "upsert", "clients": [{"id": uuid, "email": "one@x", "enable": True}]},
    )
    assert created.status_code == 200

    calls: list[tuple[str, str | None]] = []
    real = fake_xray.list_users

    def tracked(tag: str, email: str | None = None):
        calls.append((tag, email))
        return real(tag, email)

    fake_xray.list_users = tracked  # type: ignore[method-assign]

    found = client.get(f"/api/v1/cores/xray/inbounds/1644/clients/{uuid}", headers=headers)
    assert found.status_code == 200, found.text
    body = found.json()
    assert body["client"]["email"] == "one@x"
    assert body["runtime"] in {"present", "unknown", "absent"}
    assert body["presence"] in {"config", "runtime", "disabled"}
    assert all(email is not None for _tag, email in calls)

    missing = client.get(
        "/api/v1/cores/xray/inbounds/1644/clients/00000000-0000-0000-0000-000000000099",
        headers=headers,
    )
    assert missing.status_code == 404
    assert all(email is not None for _tag, email in calls)


def test_single_client_upsert_looks_up_one_email(client: TestClient, fake_xray: FakeXrayHttpClient):
    headers = {"Authorization": "Bearer dev-token"}
    assert client.post("/api/v1/cores/xray/inbounds", headers=headers, json=_sample_inbound(50, 4450)).status_code == 200

    calls: list[tuple[str, str | None]] = []
    real = fake_xray.list_users

    def tracked(tag: str, email: str | None = None):
        calls.append((tag, email))
        return real(tag, email)

    fake_xray.list_users = tracked  # type: ignore[method-assign]

    created = client.post(
        "/api/v1/cores/xray/inbounds/50/clients/batch",
        headers=headers,
        json={"mode": "upsert", "clients": [{"id": "node-1", "email": "trial@x"}]},
    )
    assert created.status_code == 200
    assert created.json()["succeeded"] == 1
    assert any(email == "trial@x" for _tag, email in calls)
    assert not any(email is None for _tag, email in calls)


def test_billing_reuses_client_counters_without_fetching_inbound_totals(client: TestClient, monkeypatch):
    from unittest.mock import AsyncMock

    app = client.app
    registry = app.state.registry
    driver = registry.get("xray")
    monkeypatch.setattr(registry.settings, "traffic_xray_reset_stats", False)
    monkeypatch.setattr(driver, "_usage_identity_rows", AsyncMock(return_value=[(1, "inbound-1", [("id", "user")])]))
    monkeypatch.setattr(driver, "_quota_index", AsyncMock(return_value={}))
    query = AsyncMock(side_effect=[
        {"user": {"user": {"downlink": 80, "uplink": 20}}},
        {"user": {"user": {"downlink": 80, "uplink": 20}}},
        {"inbound": {"inbound-1": {"downlink": 120, "uplink": 30}}},
    ])
    monkeypatch.setattr(driver, "_api_call", query)

    for _ in range(2):
        _, snapshot, _ = client.portal.call(app.state.traffic._read_core_usage_snapshot, registry, "xray")
        assert snapshot.inbounds[0].clients[0].incoming == 80
    assert [call.args[1] for call in query.await_args_list] == ["user>>>"]

    full = client.portal.call(driver.usage_snapshot)
    assert full.inbounds[0].incoming == 120
    assert [call.args[1] for call in query.await_args_list] == ["user>>>", "user>>>", "inbound>>>"]


def test_usage_snapshot_does_not_list_live_inbounds(client: TestClient, fake_xray: FakeXrayHttpClient):
    headers = {"Authorization": "Bearer dev-token"}
    assert client.post("/api/v1/cores/xray/inbounds", headers=headers, json=_sample_inbound(60, 4460)).status_code == 200

    calls = {"list": 0}
    real = fake_xray.list_inbounds

    def tracked():
        calls["list"] += 1
        return real()

    fake_xray.list_inbounds = tracked  # type: ignore[method-assign]
    before = calls["list"]
    listed = client.get("/api/v1/stats/clients/traffic/pending", headers=headers)
    assert listed.status_code == 200
    assert calls["list"] == before


def test_pending_get_skips_resample_when_fresh(client: TestClient, monkeypatch):
    headers = {"Authorization": "Bearer dev-token"}
    traffic = client.app.state.traffic
    samples = {"n": 0}
    real = traffic.sample_all

    async def counted(registry):
        samples["n"] += 1
        return await real(registry)

    async def fresh_age() -> int:
        return 0

    monkeypatch.setattr(traffic, "sample_all", counted)
    monkeypatch.setattr(traffic, "last_sample_age_ms", fresh_age)
    first = client.get("/api/v1/stats/clients/traffic/pending", headers=headers)
    second = client.get("/api/v1/stats/clients/traffic/pending", headers=headers)
    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json().get("sample_refresh_scheduled") is False
    assert second.json().get("sample_refresh_scheduled") is False
    assert samples["n"] == 0


def test_pending_get_returns_before_slow_sample_finishes(client: TestClient, monkeypatch):
    """GET must not await sample_all: panel 20s timeout caused cURL 28 with 0 bytes."""
    headers = {"Authorization": "Bearer dev-token"}
    traffic = client.app.state.traffic
    samples = {"n": 0}

    async def stale_age() -> int:
        return 999_999

    async def slow_sample(registry):
        samples["n"] += 1
        await asyncio.sleep(2)
        return {
            "clients_seen": 0,
            "pending": 0,
            "initialized": 0,
            "regressed": 0,
        }

    monkeypatch.setattr(traffic, "last_sample_age_ms", stale_age)
    monkeypatch.setattr(traffic, "sample_all", slow_sample)

    started = time.perf_counter()
    response = client.get("/api/v1/stats/clients/traffic/pending", headers=headers)
    elapsed = time.perf_counter() - started

    assert response.status_code == 200
    body = response.json()
    assert body.get("sample_refresh_scheduled") is True
    assert body.get("success") is True
    assert isinstance(body.get("users"), dict)
    assert elapsed < 1.0
    assert samples["n"] == 0
    assert elapsed < 1.0
