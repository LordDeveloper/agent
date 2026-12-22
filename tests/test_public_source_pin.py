from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from agent.errors import AgentError
from agent.support import public_source_pin

from agent.support.peer_egress import render_apply_script
from agent.support.public_source_pin import masquerade_rewrites, render_script


def test_source_pin_script_is_a_separate_table_at_priority_minus_199():
    script = render_script(
        {
            "addresses": [{"ip": "8.8.8.8", "mark": 0x51000808}],
            "peers": [{"cidr": "10.7.0.2/32", "snat": "8.8.8.8"}],
        }
    )

    assert "add table inet netinja_src" in script
    assert "priority -199" in script
    assert "ip saddr 8.8.8.8 accept" in script
    assert "meta mark 0x51000808 snat ip to 8.8.8.8" in script
    assert "ip saddr 10.7.0.2/32 snat ip to 8.8.8.8" in script
    assert "flush set inet netinja_egress pinned" in script
    assert "add element inet netinja_egress pinned { 8.8.8.8 }" in script
    assert "flush set inet netinja_egress peer_src" in script
    assert "add element inet netinja_egress peer_src { 10.7.0.2 }" in script
    assert "flush chain inet netinja_egress postrouting" not in script
    assert (
        "insert rule inet netinja_egress postrouting "
        "ip saddr 10.7.0.2/32 snat ip to 8.8.8.8 "
        'comment "netinja-wgsnat-10.7.0.2"'
    ) in script
    assert "conntrack -D" not in script
    assert "  } | nft -f -" in script
    assert "nft flush" not in script


def test_peer_egress_script_does_not_own_the_source_pin_table():
    script = render_apply_script(
        [
            {
                "addr": "10.7.0.2",
                "cidr": "10.7.0.2/32",
                "iface": "eth0",
                "table": 10001,
                "action": "lookup",
                "snat": "8.8.8.8",
            }
        ],
        public_pins=[{"ip": "8.8.8.8", "mark": 1}],
    )

    assert "nft add table inet netinja_src" not in script
    assert "flush chain inet netinja_src" not in script
    assert "nft flush chain inet netinja_egress srcpin" not in script
    assert "flush set inet netinja_egress pinned" not in script
    assert 'ip saddr 10.7.0.2/32 snat ip to 8.8.8.8 comment' in script
    assert 'oifname "eth0" snat ip to 8.8.8.8 comment' in script
    assert 'snat ip to 8.8.8.8 accept' not in script
    assert 'ip saddr != @pinned ip saddr != @peer_src masquerade' in script
    assert "flush set inet netinja_egress peer_src" not in script


def test_existing_masquerade_is_rewritten_to_skip_pinned_sources():
    listing = """
    chain postrouting {
        oifname "eth0" ip saddr != @pinned masquerade comment "netinja-egress-eth0" # handle 7
        iifname "wg0" oifname "eth0" ip saddr != @pinned ip saddr != @peer_src masquerade comment "kept" # handle 8
    }
    """
    rewrites = masquerade_rewrites(listing)
    assert len(rewrites) == 1
    handle, args = rewrites[0]
    assert handle == "7"
    assert args[args.index("oifname") + 1] == "eth0"
    assert args[args.index("@pinned") - 1] == "!="
    assert "@peer_src" in args
    assert "masquerade" in args


def test_host_address_exemption_survives_xray_rebuild(tmp_path, monkeypatch):
    config = tmp_path / "xray.json"
    config.write_text('{"outbounds": []}', encoding="utf-8")
    previous = {"addresses": [{"ip": "64.49.15.27", "mark": 0, "preserve": True}], "peers": []}

    async def load_state():
        return previous

    monkeypatch.setattr(public_source_pin, "_load_state", load_state)
    monkeypatch.setattr(public_source_pin, "_install_enabled", lambda: False)

    state = asyncio.run(public_source_pin.rebuild_from_host(None, config))

    assert state["addresses"] == previous["addresses"]
    script = render_script(state)
    assert "pinned { 64.49.15.27 }" in script
    assert "snat ip to 64.49.15.27" not in script


@pytest.fixture
def pin_runtime(tmp_path, monkeypatch):
    monkeypatch.setenv("NETINJA_PUBLIC_SOURCE_PIN", str(tmp_path / "source-pin.json"))
    monkeypatch.setattr(public_source_pin, "_state_lock", asyncio.Lock())
    monkeypatch.setattr(
        public_source_pin.shutil,
        "which",
        lambda cmd: f"/usr/sbin/{cmd}" if cmd in {"nft", "sh", "conntrack"} else None,
    )
    commands = []

    async def run(args, **kwargs):
        commands.append(list(args))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    return commands, run


def _two_peers():
    return {
        "addresses": [{"ip": "8.8.8.8", "mark": 0, "preserve": True}],
        "peers": [
            {"cidr": "10.7.0.2/32", "snat": "8.8.8.8"},
            {"cidr": "10.7.0.3/32", "snat": "8.8.8.8"},
        ],
    }


@pytest.mark.asyncio
async def test_unchanged_peer_sync_preserves_connections(pin_runtime):
    commands, run = pin_runtime
    state = _two_peers()
    await public_source_pin.apply_state(state, runner=run)
    commands.clear()

    await public_source_pin.replace_peers(list(reversed(state["peers"])), runner=run)

    assert not any(cmd[0] == "sh" for cmd in commands)
    assert not any(cmd[0] == "conntrack" for cmd in commands)


@pytest.mark.asyncio
async def test_adding_host_address_preserves_existing_peer_connections(pin_runtime):
    commands, run = pin_runtime
    await public_source_pin.apply_state(_two_peers(), runner=run)
    commands.clear()

    await public_source_pin.remember_address("9.9.9.9", preserve_only=True, runner=run)

    deleted = {cmd[-1] for cmd in commands if cmd[0] == "conntrack"}
    assert deleted == {"9.9.9.9"}


@pytest.mark.asyncio
async def test_changing_one_exit_only_clears_that_peers_connections(pin_runtime):
    commands, run = pin_runtime
    state = _two_peers()
    await public_source_pin.apply_state(state, runner=run)
    commands.clear()
    state["peers"][0]["snat"] = "9.9.9.9"

    await public_source_pin.replace_peers(state["peers"], runner=run)

    assert [cmd for cmd in commands if cmd[0] == "conntrack"] == [
        ["conntrack", "-D", "-s", "10.7.0.2"],
        ["conntrack", "-D", "-d", "10.7.0.2"],
    ]


@pytest.mark.asyncio
async def test_removing_peer_only_clears_removed_peers_connections(pin_runtime):
    commands, run = pin_runtime
    state = _two_peers()
    await public_source_pin.apply_state(state, runner=run)
    commands.clear()

    await public_source_pin.replace_peers(state["peers"][1:], runner=run)

    deleted = {cmd[-1] for cmd in commands if cmd[0] == "conntrack"}
    assert deleted == {"10.7.0.2"}


@pytest.mark.asyncio
async def test_repeated_address_sync_preserves_connections(pin_runtime):
    commands, run = pin_runtime
    await public_source_pin.apply_state(_two_peers(), runner=run)
    commands.clear()

    await public_source_pin.remember_address("8.8.8.8", preserve_only=True, runner=run)

    assert not any(cmd[0] in {"sh", "conntrack"} for cmd in commands)


@pytest.mark.asyncio
async def test_forced_repair_reinstalls_rules_without_clearing_unchanged_connections(pin_runtime):
    commands, run = pin_runtime
    state = _two_peers()
    await public_source_pin.apply_state(state, runner=run)
    commands.clear()

    await public_source_pin.replace_peers(state["peers"], runner=run, force=True)

    assert any(cmd[0] == "sh" for cmd in commands)
    assert not any(cmd[0] == "conntrack" for cmd in commands)


@pytest.mark.asyncio
@pytest.mark.parametrize("has_previous_state", [False, True])
async def test_failed_apply_is_retried(pin_runtime, has_previous_state):
    commands, run = pin_runtime
    state = _two_peers()
    if has_previous_state:
        await public_source_pin.apply_state(state, runner=run)
        state["peers"][0]["snat"] = "9.9.9.9"
    previous = public_source_pin.load_state()
    previous_script = (
        public_source_pin.script_path().read_text(encoding="utf-8")
        if has_previous_state else None
    )
    commands.clear()

    async def fail(args, **kwargs):
        return SimpleNamespace(returncode=1, stdout="", stderr="failed")

    with pytest.raises(AgentError, match="Could not apply public source pins"):
        await public_source_pin.apply_state(state, runner=fail)
    assert public_source_pin.load_state() == previous
    if has_previous_state:
        assert public_source_pin.script_path().read_text(encoding="utf-8") == previous_script
    else:
        assert not public_source_pin.script_path().exists()

    await public_source_pin.apply_state(state, runner=run)

    assert any(cmd[0] == "sh" for cmd in commands)
    assert public_source_pin.load_state()["peers"] == state["peers"]


@pytest.mark.asyncio
async def test_saved_script_upgrade_preserves_existing_connections(pin_runtime):
    commands, run = pin_runtime
    state = _two_peers()
    await public_source_pin.apply_state(state, runner=run)
    public_source_pin.script_path().write_text("#!/bin/sh\n# previous agent version\n", encoding="utf-8")
    commands.clear()

    await public_source_pin.replace_peers(state["peers"], runner=run)

    assert any(cmd[0] == "sh" for cmd in commands)
    assert not any(cmd[0] == "conntrack" for cmd in commands)
    assert public_source_pin.script_path().read_text(encoding="utf-8") == render_script(state)


@pytest.mark.asyncio
async def test_boot_restores_saved_rules_without_clearing_unchanged_connections(pin_runtime):
    commands, run = pin_runtime
    await public_source_pin.apply_state(_two_peers(), runner=run)
    commands.clear()

    await public_source_pin.rebuild_from_host(None, None, runner=run)

    assert any(cmd[0] == "sh" for cmd in commands)
    assert not any(cmd[0] == "conntrack" for cmd in commands)


@pytest.mark.asyncio
@pytest.mark.parametrize("core", ["wireguard", "amnezia"])
async def test_manual_node_pin_resync_keeps_existing_connections(pin_runtime, store, core):
    from agent.support.peer_egress import ensure_peer_source_pins

    commands, run = pin_runtime
    await store.put_doc(core, "interface", "1", {
        "name": "wg0",
        "peers": [
            {"address": "10.7.0.2", "exit_interface": "eth0", "exit_ipv4": "8.8.8.8"},
            {"address": "10.7.0.3", "exit_interface": "eth0", "exit_ipv4": "8.8.8.8"},
        ],
    })
    await ensure_peer_source_pins(store, runner=run)
    commands.clear()

    await ensure_peer_source_pins(store, runner=run)

    assert not any(cmd[0] in {"sh", "conntrack"} for cmd in commands)

    await ensure_peer_source_pins(store, runner=run, force=True)

    assert any(cmd[0] == "sh" for cmd in commands)
    assert not any(cmd[0] == "conntrack" for cmd in commands)


@pytest.mark.asyncio
async def test_concurrent_address_syncs_preserve_both_addresses_and_peers(pin_runtime):
    _commands, run = pin_runtime
    await public_source_pin.apply_state(_two_peers(), runner=run)

    await asyncio.gather(
        public_source_pin.remember_address("9.9.9.9", preserve_only=True, runner=run),
        public_source_pin.remember_address("1.1.1.1", preserve_only=True, runner=run),
    )

    saved = public_source_pin.load_state()
    assert {row["ip"] for row in saved["addresses"]} == {"8.8.8.8", "9.9.9.9", "1.1.1.1"}
    assert saved["peers"] == _two_peers()["peers"]


@pytest.mark.asyncio
async def test_pin_failure_reports_redacted_process_output(pin_runtime):
    async def fail(args, **kwargs):
        return SimpleNamespace(returncode=4, stdout="token: test-secret", stderr="nft: bad rule for 8.8.8.8")

    with pytest.raises(AgentError) as error:
        await public_source_pin.apply_state(_two_peers(), runner=fail)
    detail = str(error.value)
    assert "exit=4" in detail and "nft: bad rule for [ip]" in detail
    assert "test-secret" not in detail and "8.8.8.8" not in detail


@pytest.mark.asyncio
async def test_persistence_failure_reapplies_the_previous_pin_state(pin_runtime, monkeypatch):
    _, run = pin_runtime
    previous = _two_peers()
    await public_source_pin.apply_state(previous, runner=run)
    current = {"addresses": previous["addresses"], "peers": previous["peers"][:1]}
    scripts = []
    atomic_write = public_source_pin.aiofs.atomic_write

    async def fail_state_write(path, *args, **kwargs):
        if path == public_source_pin.state_path():
            raise OSError("disk full")
        await atomic_write(path, *args, **kwargs)

    async def observe(args, **kwargs):
        if args == ["sh", "-s"]:
            scripts.append(kwargs["input_text"])
        return await run(args, **kwargs)

    monkeypatch.setattr(public_source_pin.aiofs, "atomic_write", fail_state_write)
    with pytest.raises(OSError, match="disk full"):
        await public_source_pin.apply_state(current, runner=observe)
    assert scripts == [render_script(current), render_script(previous)]
    assert public_source_pin.load_state() == previous
    assert public_source_pin.script_path().read_text() == render_script(previous)


@pytest.mark.asyncio
async def test_linux_nft_pin_batch_is_idempotent_and_preserves_other_nat(tmp_path, monkeypatch):
    import os
    from agent.support.process import run

    if os.environ.get("AGENT_TEST_NETFILTER") != "1":
        pytest.skip("requires a dedicated Linux network namespace")

    monkeypatch.setenv("NETINJA_PUBLIC_SOURCE_PIN", str(tmp_path / "source-pin.json"))
    setup = """add table inet netinja_egress
add chain inet netinja_egress postrouting { type nat hook postrouting priority srcnat; policy accept; }
add rule inet netinja_egress postrouting oifname "eth0" ip saddr 10.44.0.0/24 masquerade comment "keep-match"
"""
    await run(["nft", "-f", "-"], input_text=setup, check=True)
    try:
        for _ in range(2):
            await public_source_pin.apply_state(_two_peers(), install_unit=False, force=True)
        command = ["nft", "list", "chain", "inet", "netinja_egress", "postrouting"]
        listing = (await run(command, check=True)).stdout
        assert listing.count("netinja-wgsnat-10.7.0.2") == 1
        assert listing.count("keep-match") == 1
        assert "ip saddr 10.44.0.0/24" in listing

        invalid = render_script(_two_peers()).replace(
            "flush chain inet netinja_src pin",
            "flush chain inet netinja_src pin\nadd rule inet netinja_src missing accept",
        )
        with pytest.raises(AgentError):
            await public_source_pin._run_pin_command(run, ["sh", "-s"], input_text=invalid)
        assert (await run(command, check=True)).stdout == listing
    finally:
        await run(["nft", "delete", "table", "inet", "netinja_src"], check=False)
        await run(["nft", "delete", "table", "inet", "netinja_egress"], check=False)
