"""Service reload rebuilds missing runtime from stored data."""

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

from agent.cli import build_parser
from agent.config import AgentSettings
from agent.db import Store
from agent.drivers.xray import XrayDriver
from agent.errors import AgentError
from agent.service_reload import _reload_tunnel_core, _reload_xray, reload_stored_services
from agent.support.mullvad import MullvadService


def test_cli_accepts_service_reload():
    args = build_parser().parse_args(["service", "reload"])
    assert args.action == "reload"
    assert args.func.__name__ == "cmd_service"


def test_missing_xray_config_is_not_invented(tmp_path):
    path = tmp_path / "config.json"

    class Driver:
        def __init__(self):
            self.settings = SimpleNamespace(
                xray=SimpleNamespace(
                    config=str(path),
                    binary="/usr/local/bin/xray",
                    api_base="http://127.0.0.1:8080",
                    username="",
                    password="",
                )
            )

        def _binary(self):
            return None

        async def _api_call(self, name, *args, **kwargs):
            raise AgentError("EXEC_ERROR", "xray down", 500)

    result = asyncio.run(_reload_xray(Driver()))
    assert result["ok"] is False
    assert "missing" in result["error"]
    assert not path.exists()



async def test_reload_filters_disabled_shadowsocks_users_before_start(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    disabled = {"email": "disabled", "method": "aes-128-gcm", "password": "disabled-password"}
    active = {"email": "active", "method": "aes-128-gcm", "password": "active-password"}
    path.write_text(json.dumps({"inbounds": [
        {"tag": "inbound-1671", "protocol": "shadowsocks", "settings": {
            "clients": [disabled], "users": [disabled], "network": "tcp,udp",
        }},
        {"tag": "inbound-1672", "protocol": "shadowsocks", "settings": {"clients": [disabled, active]}},
    ]}))
    store = SimpleNamespace(list_docs=AsyncMock(return_value=[disabled]))
    driver = XrayDriver(AgentSettings(xray_config=str(path)), None, store)
    monkeypatch.setattr(driver, "_binary", lambda: "xray")
    monkeypatch.setattr("agent.xray_service.binary_has_httpapi", lambda _binary: True)

    def check_config(config):
        first, second = [inbound["settings"] for inbound in config["inbounds"]]
        assert first["clients"] == first["users"] == []
        assert "password" not in first
        assert second["clients"] == [active]

    async def validate(_binary, config):
        check_config(config)

    async def start(**_kwargs):
        check_config(json.loads(path.read_text()))
        return {"started": True}

    async def import_config(config, **_kwargs):
        check_config(config)

    async def api_call(name, tag):
        assert name == "list_users", "Reload must not remove disabled users one at a time"
        return [active] if tag == "inbound-1672" else []

    monkeypatch.setattr("agent.drivers.xray.validate_xray_config", validate)
    monkeypatch.setattr("agent.xray_service.ensure_xray_running", start)
    monkeypatch.setattr(driver, "import_config", import_config)
    monkeypatch.setattr(driver, "_api_call", api_call)

    result = await _reload_xray(driver)

    assert result["ok"] is True
    assert result["removed_disabled"] == 2

def test_down_tunnel_is_brought_up_and_live_tunnel_is_synced():
    class Driver:
        def __init__(self):
            self.up: list[str] = []
            self.synced: list[str] = []

        def list_interfaces(self):
            return [{"id": "1", "name": "wg0"}, {"id": "2", "name": "wg1"}]

        async def get_interface(self, iface_id):
            name = "wg0" if str(iface_id) == "1" else "wg1"
            return {"id": iface_id, "name": name}

        async def _peer_dump(self, _name):
            return {}

        async def _interface_is_up(self, name):
            return name == "wg1"

        async def _bring_up(self, iface):
            self.up.append(iface["name"])
            return {"name": iface["name"], "ok": True}

        async def _apply_live(self, iface):
            self.synced.append(iface["name"])

    driver = Driver()
    result = asyncio.run(
        _reload_tunnel_core(driver, key="wireguard", progress=None, step=0, total=1)
    )
    assert result["ok"] is True
    assert result["brought_up"] == ["wg0"]
    assert result["synced"] == ["wg1"]
    assert driver.up == ["wg0"]


def test_reload_awaits_async_list_interfaces():
    class Driver:
        def __init__(self):
            self.up: list[str] = []

        async def list_interfaces(self):
            return [{"id": "1", "name": "awg0"}]

        async def get_interface(self, iface_id):
            return {"id": iface_id, "name": "awg0"}

        async def _peer_dump(self, _name):
            return {}

        async def _interface_is_up(self, name):
            return False

        async def _bring_up(self, iface):
            self.up.append(iface["name"])
            return {"name": iface["name"], "ok": True}

        async def _apply_live(self, iface):
            raise AssertionError("down interface should be brought up")

    driver = Driver()
    result = asyncio.run(
        _reload_tunnel_core(driver, key="amnezia", progress=None, step=0, total=1)
    )
    assert result["ok"] is True
    assert result["brought_up"] == ["awg0"]
    assert driver.up == ["awg0"]


def test_reload_invokes_progress_callback(monkeypatch):
    seen: list[tuple[str, int, int]] = []

    async def ok(*_args, **_kwargs):
        return {"ok": True, "skipped": True}

    monkeypatch.setattr("agent.service_reload._reload_core", ok)
    monkeypatch.setattr("agent.service_reload._reload_mullvad", ok)
    monkeypatch.setattr("agent.service_reload._reload_peer_egress", ok)

    class Registry:
        def enabled_drivers(self):
            return [("wireguard", object())]

        def get(self, key, require_enabled=False):
            return object()

    def progress(label, done, total):
        seen.append((label, done, total))
        assert 1 <= done <= total

    asyncio.run(
        reload_stored_services(
            SimpleNamespace(wireguard_config_dir="/tmp"),
            object(),
            Registry(),
            progress=progress,
        )
    )
    assert seen
    assert any("wireguard" in row[0] for row in seen)


def test_reload_reports_disabled_cores_and_a_failed_one(monkeypatch):
    async def core(key, driver, *, progress=None, step=0, total=1):
        if key == "wireguard":
            return {"ok": False, "error": "wg-quick missing"}
        return {"ok": True, "skipped": True}

    async def skipped(*_args, **_kwargs):
        return {"ok": True, "skipped": True, "reason": "nothing stored"}

    monkeypatch.setattr("agent.service_reload._reload_core", core)
    monkeypatch.setattr("agent.service_reload._reload_mullvad", skipped)
    monkeypatch.setattr("agent.service_reload._reload_peer_egress", skipped)

    class Registry:
        def enabled_drivers(self):
            return [("wireguard", object())]

        def get(self, key, require_enabled=False):
            return object()

    report = asyncio.run(reload_stored_services(SimpleNamespace(), object(), Registry()))
    assert report["ok"] is False
    assert report["cores"]["xray"]["skipped"] is True
    assert report["cores"]["wireguard"]["error"] == "wg-quick missing"
    assert report["cores"]["mullvad"]["skipped"] is True


def _runner(args, timeout=30, check=False, input_text=None):
    if len(args) >= 2 and args[0] == "wg-quick" and args[1] == "strip":
        return SimpleNamespace(returncode=0, stdout="[Interface]\nPrivateKey = abc\n", stderr="")
    return SimpleNamespace(returncode=0, stdout="active\n", stderr="")


def test_mullvad_reload_rewrites_a_deleted_conf(tmp_path):
    async def run():
        store = Store(tmp_path / "agent.db")
        await store.open()
        try:
            await store.put_doc(
                "mullvad",
                "settings",
                "account",
                {"private_key": "privkeyprivkeyprivkeyprivkeyprivkey12=", "address": "10.64.0.8/32"},
            )
            await store.put_doc(
                "mullvad",
                "location",
                "de",
                {
                    "country_code": "de",
                    "iface": "de",
                    "pubkey": "relayrelayrelayrelayrelayrelayrelayrelayrelay=",
                    "endpoint": "185.213.154.0:51820",
                },
            )
            service = MullvadService(
                store,
                config_dir=tmp_path / "wg",
                runner=_runner,
                persist_script=tmp_path / "bin" / "hold.sh",
                persist_unit_path=tmp_path / "unit" / "mullvad.conf",
            )
            return await service.reload_bindings()
        finally:
            await store.close()

    result = asyncio.run(run())

    text = (tmp_path / "wg" / "de.conf").read_text(encoding="utf-8")
    assert result["ok"] is True
    assert result["rebuilt"] == ["de"]
    assert "PrivateKey = privkeyprivkeyprivkeyprivkeyprivkey12=" in text
    assert "Address = 10.64.0.8/32" in text
    assert "PublicKey = relayrelayrelayrelayrelayrelayrelayrelayrelay=" in text
    assert "Endpoint = 185.213.154.0:51820" in text



async def test_mullvad_reload_reports_each_interface_and_runs_in_parallel(tmp_path, monkeypatch):
    store = SimpleNamespace(
        list_docs=AsyncMock(return_value=[{"country_code": name, "iface": name} for name in ("de", "fr")]),
        get_doc=AsyncMock(return_value=None),
    )
    service = MullvadService(store, config_dir=tmp_path, lifecycle_concurrency=2)
    for iface in ("de", "fr"):
        (tmp_path / f"{iface}.conf").write_text("[Interface]\nAddress = 10.64.0.8/32\n")
    entered = set()
    both_entered = asyncio.Event()
    updates = []

    async def bring_up(iface, _path):
        entered.add(iface)
        if len(entered) == 2:
            both_entered.set()
        await asyncio.wait_for(both_entered.wait(), timeout=1)
        if iface == "fr":
            raise AgentError("EXEC_ERROR", "Could not bring up tunnel", 500)

    monkeypatch.setattr(service, "_iface_up", lambda _iface: False)
    monkeypatch.setattr(service, "_sync_iface", bring_up)
    monkeypatch.setattr(service, "_ensure_persist_unit", AsyncMock(return_value={"ok": True}))

    result = await service.reload_bindings(on_progress=updates.append)

    assert result["ok"] is False
    assert result["restored"] == result["persisted"] == ["de"]
    assert result["failed"] == [{"iface": "fr", "error": "Could not bring up tunnel"}]
    assert updates[0] == "Restoring 2 interface(s)"
    assert updates[-1].startswith("2/2 interfaces checked")

def test_mullvad_reload_keeps_a_live_conf(tmp_path):
    conf = tmp_path / "wg" / "de.conf"
    conf.parent.mkdir()
    original = (
        "[Interface]\n"
        "PrivateKey = keepmekeepmekeepmekeepmekeepmekeepme=\n"
        "Address = 10.64.0.8/32\n"
        "\n"
        "[Peer]\n"
        "PublicKey = relayrelayrelayrelayrelayrelayrelayrelayrelay=\n"
        "Endpoint = 185.213.154.0:51820\n"
    )
    conf.write_text(original, encoding="utf-8")

    async def run():
        store = Store(tmp_path / "agent.db")
        await store.open()
        try:
            await store.put_doc(
                "mullvad",
                "settings",
                "account",
                {"private_key": "privkeyprivkeyprivkeyprivkeyprivkey12=", "address": "10.64.0.8/32"},
            )
            await store.put_doc(
                "mullvad",
                "location",
                "de",
                {
                    "country_code": "de",
                    "iface": "de",
                    "pubkey": "relayrelayrelayrelayrelayrelayrelayrelayrelay=",
                    "endpoint": "185.213.154.0:51820",
                },
            )
            service = MullvadService(
                store,
                config_dir=tmp_path / "wg",
                runner=_runner,
                persist_script=tmp_path / "bin" / "hold.sh",
                persist_unit_path=tmp_path / "unit" / "mullvad.conf",
            )
            service._iface_up = lambda iface: True
            return await service.reload_bindings()
        finally:
            await store.close()

    result = asyncio.run(run())

    assert result["ok"] is True
    assert result["rebuilt"] == []
    assert conf.read_text(encoding="utf-8") == original
