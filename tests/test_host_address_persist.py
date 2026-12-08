import asyncio
from unittest.mock import AsyncMock, patch

from agent.support import host_address_persist


def test_render_script_adds_the_address_and_a_from_source_route():
    script = host_address_persist.render_script(
        [{"interface": "eth0", "address": "8.8.8.8", "prefix": 32}]
    )

    assert "ip addr add 8.8.8.8/32 dev eth0" in script
    assert "from 8.8.8.8 lookup" in script
    assert "src 8.8.8.8" in script


def test_replace_persists_the_set_and_removes_a_dropped_address(tmp_path, monkeypatch):
    state = tmp_path / "host-addresses.json"
    monkeypatch.setenv("NETINJA_HOST_ADDRESSES", str(state))
    host_address_persist.save_state(
        [{"interface": "eth0", "address": "1.1.1.1", "prefix": 32}]
    )

    removed = []
    added = []

    async def fake_remove(name, address, *, prefix=32, runner=None):
        removed.append((name, address, prefix))
        return {"removed": True}

    async def fake_add(name, address, *, prefix=32, runner=None):
        added.append((name, address, prefix))
        return {"added": True, "interface": name, "address": address, "prefix": prefix}

    async def run():
        with patch.object(host_address_persist, "remove_interface_address", side_effect=fake_remove), patch.object(
            host_address_persist, "add_interface_address", side_effect=fake_add
        ), patch.object(
            host_address_persist, "_install_source_route", new=AsyncMock()
        ), patch.object(
            host_address_persist, "_pin_addresses", new=AsyncMock()
        ), patch.object(
            host_address_persist, "ensure_unit", new=AsyncMock()
        ):
            return await host_address_persist.replace_host_addresses(
                [{"interface": "eth1", "address": "8.8.8.8"}]
            )

    result = asyncio.run(run())

    assert removed == [("eth0", "1.1.1.1", 32)]
    assert added == [("eth1", "8.8.8.8", 32)]
    assert result["addresses"] == [{"interface": "eth1", "address": "8.8.8.8", "prefix": 32}]
    assert "ip addr add 8.8.8.8/32 dev eth1" in (tmp_path / "netinja-host-addresses.sh").read_text(encoding="utf-8")
    assert host_address_persist.load_state() == result["addresses"]


def test_normalize_rows_drops_private_addresses_and_duplicate_ips():
    rows = host_address_persist.normalize_rows(
        [
            {"interface": "eth0", "address": "10.0.0.5"},
            {"interface": "eth0", "address": "8.8.8.8"},
            {"interface": "eth1", "address": "8.8.8.8", "prefix": 24},
            {"interface": "1bad", "address": "9.9.9.9"},
        ]
    )

    assert rows == [{"interface": "eth0", "address": "8.8.8.8", "prefix": 32}]
