"""Synthetic SQLite CRUD benchmark. Run with PYTHONPATH=src python scripts/bench_client_crud.py.

Uses a temporary database; never contacts or changes a running VPN core.
"""
from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from sqlalchemy import event

from agent.db import Store


async def benchmark(count: int) -> None:
    with TemporaryDirectory() as directory:
        store = Store(Path(directory) / "bench.db")
        await store.open()
        try:
            for core, kind, key in [("wireguard", "interface", "peers"), ("amnezia", "interface", "peers"),
                                    ("l2tp", "server", "users"), ("openvpn", "server", "users"),
                                    ("xray", "client_quota", "")]:
                doc = {"id": "1", key: [{"id": f"p-{i}", "email": f"{i}@x"} for i in range(count)]}
                puts = [(f"p-{i}", {"id": f"p-{i}", "client_link_uuid": f"p-{i}", "email": f"{i}@x", "volume": 1000}) for i in range(count)]
                if key:
                    await store.put_doc(core, kind, "1", doc)
                    doc[key][count // 2]["name"] = "changed"
                else:
                    await store.write_docs(core, kind, puts)
                sql = []
                def record(_conn, _cursor, statement, _params, _context, _many):
                    sql.append(statement)
                engine = store._runtime._write_engine.sync_engine
                event.listen(engine, "before_cursor_execute", record)
                started = perf_counter()
                if key:
                    await store.put_doc(core, kind, "1", doc)
                else:
                    await store.write_docs(core, kind, puts, [f"alias-{i}" for i in range(count)])
                elapsed = perf_counter() - started
                event.remove(engine, "before_cursor_execute", record)
                print(json.dumps({"core": core, "clients": count, "operation": "update_one_parent_member" if key else "quota_batch_with_alias_cleanup",
                                  "milliseconds": round(elapsed * 1000, 2), "sql_statements": len(sql)}))
        finally:
            await store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clients", type=int, default=3000)
    args = parser.parse_args()
    if args.clients < 1:
        parser.error("--clients must be positive")
    asyncio.run(benchmark(args.clients))
