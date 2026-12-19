# Worker and idle CPU fixes (v0.4.308)

## Task-file feedback loop

The API and worker keep independent task-manager instances. Both write `egress/tasks.json` and `bandwidth/tasks.json`: the API writes queued work; the worker writes running/completed/failed status. Previously `watch_task_files` treated every mtime change as a new request and called `enqueue`/`reconcile`. A completion therefore scheduled another full routing/bandwidth pass on the next one-second poll. Even routing for disabled cores could be queued. The loop could continue without any further user changes.

The watcher now calls `wake_from_disk`. A manager recognizes its own writes using the mtime it remembered when saving. An external file is loaded once; only queued work wakes the consumer, without generating a new task, incrementing its generation, or writing the file again. Routing reconstructs a full reconcile plan only for cores with queued jobs. API enqueue methods refresh persisted statuses first, so an older API-side copy does not replay already completed jobs. Periodic reconciliation and retry/recovery remain enabled.

## Sampling and HTTP probes

The traffic worker no longer launches a second full Xray stats dump during its idle window. Overloaded sample cycles reserve at least their own elapsed duration as rest; normal cheap cycles retain the configured cadence, with at least one second of rest. This bounds sampling's share of wall time to roughly half under overload, rather than continuously starting the next cycle with a zero timeout. It is not a hard CPU quota. Sampling remains serial and counters are collected on subsequent cycles; heavy nodes can see a longer billing refresh interval.

Panel-owned Xray quota enforcement no longer queries live traffic counters it will never use. Disabled credentials are still removed, and local-volume enforcement still reads counters when enabled. L2TP traffic snapshots skip PPP process/network scans if no visible users are enabled. Repeated `/health` and core-list requests share one set of probes through the existing three-second read cache; results are copied before returning them to callers. Health can therefore lag a lifecycle change by up to three seconds.

## IPsec

The screenshot identifies `charon` CPU use but does not establish its cause. Repeated route replacement can generate kernel netlink events consumed by IPsec, so stopping the agent feedback loop removes one source of unnecessary work for the daemon. This release does not change IPsec cryptographic settings or stop a shared daemon based on a client count. A daemon with no authenticated users can still be processing incoming IKE packets, kernel events, retransmissions, or work from another IPsec configuration. No production host was connected for profiling, so an actual CPU reduction for `charon` is not claimed.

## Verification

`tests/test_idle_cpu.py` covers independent API/worker instances, one-shot queue consumption, ignored worker status writes, a subsequent real API job, repeated idle checks, an actual watcher/consumer cycle, sampling backpressure, coalesced health probes and cache expiry, panel-owned disable enforcement without live counters, and idle L2TP snapshots. These tests use temporary task files and mocked kernel/core operations. They do not measure production CPU percentages.

In a controlled watcher/consumer reproduction, one API routing job caused **6 route-apply calls over 3.2 seconds** on v0.4.307, including redundant work for the other core. The corrected watcher performed **1 call** over the same period. This measures scheduled work with mocked route commands, not real IPsec CPU. The focused worker/routing/bandwidth/quota/L2TP/release checks passed: 89 tests, with 3 privileged netfilter tests skipped locally.

Full-suite comparison on Python 3.12: v0.4.307 had 679 passed, 37 failed, 5 skipped, and 1 deselected; v0.4.308 had 691 passed, the same 37 failing test names, 5 skipped, and 1 deselected. The deselected cancellation test already hung on the baseline. All 12 added idle/CPU regression cases passed. Live-server CPU and IPsec profiling were unavailable.
