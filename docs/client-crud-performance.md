# Client CRUD performance (0.4.307)

Large client sets made a small CRUD request hold the shared database write lock while issuing one SELECT for every existing peer or user. A 3,000-member parent update issued 3,005 statements. Xray quota batches also flushed and queried each client separately and deleted each legacy alias separately. Every Xray quota write invalidated the entire quota index, forcing the next request to reload all quota documents.

The shared persistence path now loads parent members once, keeps strong references to ORM rows, and fetches incoming identities from other parents in chunks of 400. Unchanged client rows are retained. Moves, stale-member deletion, traffic cursors, and their pending traffic remain supported. WireGuard, AmneziaWG, L2TP, and OpenVPN all use this path.

Xray quota batches prefetch clients and quotas by primary key in chunks, stage rows, flush once, and delete aliases in chunks in the same transaction. Unchanged client metadata and quota rows are not rewritten. Xray updates its warm quota index after a successful write, retaining its original 30-second expiry. Revisions prevent overlapping writes or an older in-flight read from republishing a stale cache. Failed writes invalidate the cache. Large Xray config JSON uses the existing background JSON decoder instead of parsing on the event loop.

CRUD still waits for required persistent state and core runtime application. Xray runtime and config persistence verification stays in the request. This change does not turn a failed core update into a successful HTTP response, or add an untracked background mutation. Existing routing workers continue to manage their existing background work.

## Reproduce the database benchmark

```sh
python -m venv .venv
.venv/bin/pip install -e '.[dev]'
PYTHONPATH=src .venv/bin/python scripts/bench_client_crud.py --clients 3000
```

The benchmark uses a temporary SQLite database and never contacts a VPN core. Run the same script with `PYTHONPATH` pointing to each checkout's `src` to compare revisions. The parent operation changes one existing member of a 3,000-member document. The Xray operation repeats a 3,000-quota batch and cleans 3,000 absent aliases.

Observed on the same Cloud environment against base `97b8d5a`:

| Core / database operation | Before (ms) | After (ms) | SQL before → after |
| --- | ---: | ---: | ---: |
| WireGuard, one member changed | 1277 | 132 | 3005 → 5 |
| AmneziaWG, one member changed | 1503 | 75 | 3005 → 5 |
| L2TP, one member changed | 1317 | 89 | 3005 → 5 |
| OpenVPN, one member changed | 1330 | 157 | 3005 → 5 |
| Xray, quota batch and alias cleanup | 10695 | 235 | 18001 → 33 |

Wall times vary with machine load and filesystem latency. These are database timings, not end-to-end provisioning or protocol-switch times. Real Xray HTTP API calls, config persistence, route updates, certificate creation, and service reloads can still dominate latency. Production measurements need representative client counts, core versions, and the same API request that the panel sends. MySQL was not available for a live benchmark; the changes use SQLAlchemy ORM queries and bounded IN predicates rather than database-specific upsert syntax.

For production diagnosis, `SLOW_QUERY_LOG_MS` and `SLOW_REQUEST_LOG_MS` default to 500 ms. The SQL log reports writer-lock wait, statement count, and slowest statement; request logs and `X-RUNTIME` distinguish database, command, and core HTTP work. Server resources alone do not eliminate serialization or upstream HTTP latency.

## Regression coverage

`tests/test_client_crud_scaling.py` checks bounded SQL counts for all parent-backed cores and Xray quotas; one-row updates; cursor preservation; cross-parent moves; duplicate keys; large stale-member deletion; batched alias deletion; unchanged quotas; cache projection and expiry behavior; failed writes; an in-flight stale read; and large-config decoding off the event loop.

Validation used Python 3.12 and SQLite. The focused CRUD, persistence, Xray identity/baseline, and pending-traffic suite passed (45 tests). A full baseline comparison found the same 37 failing tests on base `97b8d5a` and the modified checkout, with no new failing test names. `test_read_deadline.py::test_cancelling_the_only_waiter_cancels_the_snapshot` hung on both checkouts and was deselected from that comparison. These existing failures are recorded rather than hidden by weakening assertions. Live-core and production latency testing remains necessary before release deployment.
