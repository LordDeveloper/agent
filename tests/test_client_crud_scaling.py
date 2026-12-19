"""CRUD SQL round trips must scale with batches, not existing client count."""
from __future__ import annotations

from contextlib import contextmanager

import pytest
from sqlalchemy import event, text

from agent.db import Store
from tests.fake_xray import FakeXrayHttpClient
from tests.test_client_persistence import _xray


@contextmanager
def statements(store):
    seen = []
    engine = store._runtime._write_engine.sync_engine
    def record(_conn, _cursor, statement, _params, _context, _many):
        seen.append(statement)
    event.listen(engine, "before_cursor_execute", record)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", record)


@pytest.mark.parametrize("core,kind,members_key", [
    ("wireguard", "interface", "peers"), ("amnezia", "interface", "peers"),
    ("openvpn", "server", "users"), ("l2tp", "server", "users"),
])
async def test_parent_update_has_bounded_queries_and_preserves_cursors(tmp_path, core, kind, members_key):
    store = Store(tmp_path / "agent.db")
    await store.open()
    try:
        doc = {"id": "1", members_key: [{"id": f"p-{i}", "email": f"{i}@x"} for i in range(801)]}
        await store.put_doc(core, kind, "1", doc)
        async with store._runtime.writing() as session:
            await session.execute(text("UPDATE clients SET incoming=123, outgoing=456 WHERE core_id=:core"), {"core": core})
            await session.commit()
        doc[members_key][400]["name"] = "changed"
        with statements(store) as seen:
            await store.put_doc(core, kind, "1", doc)
        assert sum(sql.startswith("SELECT") for sql in seen) <= 4
        updates = [sql for sql in seen if sql.startswith("UPDATE clients")]
        assert len(updates) == 1
        assert await store._fetch("SELECT incoming, outgoing FROM clients WHERE core_id=? AND id=?", (core, "p-400")) == [(123, 456)]
        saved = await store.get_doc(core, kind, "1")
        assert len(saved[members_key]) == 801
        assert next(row for row in saved[members_key] if row["id"] == "p-400")["name"] == "changed"
    finally:
        await store.close()


async def test_parent_sync_handles_moves_duplicates_and_large_deletes(tmp_path):
    store = Store(tmp_path / "agent.db")
    await store.open()
    try:
        await store.put_doc("wireguard", "interface", "old", {"peers": [{"id": "move"}]})
        peers = [{"id": f"p-{i}"} for i in range(1200)] + [{"id": "move"}, {"id": "move", "name": "last"}]
        with statements(store) as seen:
            await store.put_doc("wireguard", "interface", "new", {"peers": peers})
        assert sum(sql.startswith("SELECT") for sql in seen) <= 7
        assert not (await store.get_doc("wireguard", "interface", "old")).get("peers")
        await store.put_doc("wireguard", "interface", "new", {"peers": [{"id": "move", "name": "last"}]})
        assert (await store.get_doc("wireguard", "interface", "new"))["peers"][0]["name"] == "last"
        assert await store._fetch("SELECT count(*) FROM clients") == [(1,)]
    finally:
        await store.close()


async def test_quota_batch_queries_are_chunked_and_duplicate_keys_last_win(tmp_path):
    store = Store(tmp_path / "agent.db")
    await store.open()
    try:
        puts = [(f"n-{i}", {"id": f"n-{i}", "volume": i}) for i in range(801)]
        with statements(store) as seen:
            await store.write_docs("xray", "client_quota", puts)
        assert sum(sql.startswith("SELECT") for sql in seen) <= 7
        await store.write_docs("xray", "client_quota", [("n-0", {"volume": 9}), ("n-0", {"volume": 10})], ["n-1"])
        assert (await store.get_doc("xray", "client_quota", "n-0"))["volume"] == 10
        assert await store.get_doc("xray", "client_quota", "n-1") is None
        assert await store._fetch("SELECT count(*) FROM quotas") == [(800,)]
    finally:
        await store.close()


async def test_xray_writes_keep_quota_cache_fresh_without_full_reload(tmp_path, monkeypatch):
    store, driver, _ = await _xray(tmp_path, FakeXrayHttpClient())
    try:
        reads = 0
        original = store.list_docs
        async def counted(*args):
            nonlocal reads
            reads += 1
            return await original(*args)
        monkeypatch.setattr(store, "list_docs", counted)
        await driver._quota_index()
        original_expiry = driver._quota_index_cache[0]
        await driver._save_client_quotas([{"id": "proto", "node_id": "node", "client_link_uuid": "proto", "email": "old@x", "volume": 12}])
        first = await driver._quota_index()
        assert first["n:node"]["volume"] == 12
        await driver._save_client_quotas([{"id": "new-proto", "node_id": "node", "client_link_uuid": "new-proto", "email": "new@x", "volume": 24}])
        second = await driver._quota_index()
        assert second["n:node"]["volume"] == 24
        assert "e:old@x" not in second
        assert "l:proto" not in second
        assert second["l:new-proto"]["email"] == "new@x"
        assert reads == 1
        assert driver._quota_index_cache[0] == original_expiry
        assert first["n:node"]["volume"] == 12  # earlier readers keep their snapshot
        cached = second["n:node"]
        driver._quota_index_cache = (original_expiry - 60, second)
        assert (await driver._quota_index())["n:node"] == cached
        assert reads == 2
    finally:
        await store.close()


async def test_xray_cache_matches_cold_quota_projection(tmp_path):
    store, driver, _ = await _xray(tmp_path, FakeXrayHttpClient())
    try:
        await driver._quota_index()
        await driver._save_client_quotas([{"id": "n", "is_enabled": False, "volume": 0,
                                          "expires_at": None, "_incoming": 0, "_outgoing": 3}])
        cached = await driver._quota_index()
        driver._quota_index_cache = None
        assert cached == await driver._quota_index()
    finally:
        await store.close()


async def test_quota_alias_cleanup_is_batched(tmp_path):
    store = Store(tmp_path / "agent.db")
    await store.open()
    try:
        puts = [(f"n-{i}", {"id": f"n-{i}"}) for i in range(801)]
        await store.write_docs("xray", "client_quota", puts)
        with statements(store) as seen:
            await store.write_docs("xray", "client_quota", [], [key for key, _ in puts])
        assert len([sql for sql in seen if sql.startswith("DELETE")]) == 6
        assert await store._fetch("SELECT count(*) FROM clients") == [(0,)]
        assert await store._fetch("SELECT count(*) FROM quotas") == [(0,)]
    finally:
        await store.close()


async def test_quota_write_failure_invalidates_cache(tmp_path, monkeypatch):
    store, driver, _ = await _xray(tmp_path, FakeXrayHttpClient())
    try:
        await driver._quota_index()
        async def fail(*_args):
            raise RuntimeError("write failed")
        monkeypatch.setattr(store, "write_docs", fail)
        with pytest.raises(RuntimeError, match="write failed"):
            await driver._save_client_quotas([{"id": "n"}])
        assert driver._quota_index_cache is None
        assert "n:n" not in await driver._quota_index()
    finally:
        await store.close()


async def test_inflight_quota_read_cannot_repopulate_stale_cache(tmp_path, monkeypatch):
    import asyncio
    store, driver, _ = await _xray(tmp_path, FakeXrayHttpClient())
    try:
        original = store.list_docs
        read_started, release = asyncio.Event(), asyncio.Event()
        async def delayed(*args):
            rows = await original(*args)
            read_started.set()
            await release.wait()
            return rows
        monkeypatch.setattr(store, "list_docs", delayed)
        reader = asyncio.create_task(driver._quota_index())
        await read_started.wait()
        await driver._save_client_quotas([{"id": "n", "volume": 10}])
        release.set()
        await reader
        assert driver._quota_index_cache is None
        assert (await driver._quota_index())["n:n"]["volume"] == 10
    finally:
        await store.close()


async def test_quota_noop_does_not_rewrite_client_or_quota_rows(tmp_path):
    store = Store(tmp_path / "agent.db")
    await store.open()
    try:
        puts = [("n", {"id": "n", "node_id": "n", "client_link_uuid": "uuid", "email": "a@x", "volume": 10})]
        await store.write_docs("xray", "client_quota", puts)
        with statements(store) as seen:
            await store.write_docs("xray", "client_quota", puts)
        assert not any(sql.startswith("UPDATE") for sql in seen)
    finally:
        await store.close()


async def test_large_xray_config_is_decoded_off_loop(tmp_path, monkeypatch):
    import json
    import threading
    from agent.database import json_codec
    store, driver, config = await _xray(tmp_path, FakeXrayHttpClient())
    try:
        config.write_text(json.dumps({"inbounds": [], "padding": "x" * (128 * 1024)}))
        thread_ids = []
        original = json_codec.loads
        def tracked(raw):
            thread_ids.append(threading.get_ident())
            return original(raw)
        monkeypatch.setattr(json_codec, "loads", tracked)
        assert len((await driver._cached_config())["padding"]) == 128 * 1024
        assert thread_ids and all(value != threading.get_ident() for value in thread_ids)
    finally:
        await store.close()


async def test_quota_cache_uses_committed_state_when_scope_rejects_update(tmp_path):
    from agent.auth_scope import current_scope, request_isolated, set_current_scope, set_request_isolation
    original_scope, original_isolation = current_scope(), request_isolated()
    store, driver, _ = await _xray(tmp_path, FakeXrayHttpClient())
    try:
        set_current_scope("owner")
        set_request_isolation(True)
        await driver._save_client_quotas([{"id": "n", "volume": 10}])
        await driver._quota_index()
        set_current_scope("other")
        await driver._save_client_quotas([{"id": "n", "volume": 99}])
        assert (await driver._quota_index())["n:n"]["volume"] == 10
        driver._quota_index_cache = None
        assert (await driver._quota_index())["n:n"]["volume"] == 10
    finally:
        set_current_scope(original_scope)
        set_request_isolation(original_isolation)
        await store.close()
