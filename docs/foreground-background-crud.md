# Foreground client data and background routing (v0.4.309)

Client CRUD acknowledges saved client data without waiting for host policy routing or traffic-control work.

| Work | Where it runs |
| --- | --- |
| Validation, identity and address allocation, database writes | Request |
| Essential native client configuration (Xray user API, WG/AWG peers) | Request |
| L2TP chap-secrets and OpenVPN passwd/CCD publication | Request |
| Host policy routes, egress rules, boot routing scripts and bandwidth | Worker |
| OpenVPN configuration/restart required by user-pool growth | Worker |

WireGuard/Amnezia already queued policy routing. L2TP and OpenVPN now use the same persistent scheduler instead of waiting for egress commands in their user create/update/delete and batch paths. Xray's native user registration and persistence verification remain foreground operations; no host policy-routing pass is added to Xray client CRUD. Server lifecycle actions such as an explicit restart retain their existing semantics.

WG/AWG/L2TP/OpenVPN client write responses include `data_status: completed`. For clients with background routing, `provisioning_status` can be `pending`, `running`, `failed`, or `completed`, and `background_tasks` separates routing from bandwidth. Existing WireGuard/Amnezia `provisioning`, `routing`, and `bandwidth` objects remain available. A saved record is not a claim that routing is active.

Example response metadata while a job is queued:

```json
{
  "success": true,
  "data_status": "completed",
  "provisioning_status": "pending",
  "background_tasks": {"routing": "pending", "bandwidth": "pending"}
}
```

Poll the authenticated endpoint `GET /api/v1/status/routing?core=openvpn&client_id=CLIENT_ID` for task status, generation, retries, and the last error. Omit `client_id` for the caller's tasks in that core. Tasks are filtered by token ownership. Failed kernel verification and unavailable exits do not produce a completed routing status.

## Ordering and recovery

The worker reads current database state when it runs. Multiple changes coalesce; a queued create cannot restore a client deleted before execution. Full reconciliation uses persisted prior egress state to remove obsolete addresses/routes. Queued work, cleanup keys, selected interfaces and pool-restart requests survive process restart. API enqueues and worker completion writes use a cross-process file lock and atomic replacement, preserving newer requests that arrive while a worker is applying routes. Queue entries are keyed by core, token scope and client so bulk tasks from different cores/tokens cannot overwrite each other.

Nested companion work executes within the routing worker instead of enqueueing itself recursively. Failed work retries, remains visible after retry exhaustion, and can be superseded by a later successful core reconcile. Periodic/startup reconciliation remains enabled. OpenVPN pool growth also records its desired subnet in the same database write as the client; a separate applied-subnet record lets periodic reconciliation recover an interrupted enqueue or failed restart. The worker's pool update writes server configuration without rewriting foreground authentication files.

Data/auth publication and queue persistence complete before success. They are separate persistence steps: if queue publication fails, the request fails even though its data write may already exist. Reconciliation and subsequent requests read saved state. Short queue-file writes still execute in the request; kernel routing, egress scripts and pool-growth service restarts execute in the worker. Standalone driver calls without a configured scheduler retain inline fallback behavior.

## Validation

The focused CRUD/persistence/worker/routing/bandwidth/release suite passed 106 tests; three privileged netfilter tests were skipped locally. Regression coverage includes real database create/update/delete before route execution, restart recovery, multiple cores, concurrent API processes, a new request arriving during an older apply, failed kernel verification, scoped status, nested companion work, and pool-growth recovery without an original queue job. Tests mock host/kernel operations; production end-to-end response latency was not measured.

Final full-suite run: 703 passed, 37 failed, 5 skipped, 1 deselected. There were no failing test names absent from the v0.4.308 baseline. The baseline run additionally failed a timing-sensitive region-probe test (690 passed, 38 failed); that test passed in the final run. The previously hanging cancellation test was deselected on both revisions. Existing failing tests were retained unchanged.
