# Xray client CRUD latency (v0.4.310)

The routing-worker changes in v0.4.309 did not remove unnecessary waits in Xray's native client CRUD path. This release addresses that path directly.

## Removed work

- Before calling the actual endpoint, `_api()` used to call `/api/stats/sys` for readiness. This could hold a healthy users API behind a slow stats endpoint. Normal requests now contact the requested endpoint directly; service start/repair remains lifecycle/bootstrap work. A stopped or unreachable core returns its actual API error instead of implicitly starting/repairing the service inside the request.
- Single-client delete fetched a full live inbound/user list after removal merely to get protocol metadata. Update fetched that same list before editing. Both now read persisted inbound data; runtime-only updates use a targeted user query as a fallback.
- Batch lookups and verification requested all inbound users when more than one email was supplied. They now use bounded, filtered queries for the requested emails. Normal client CRUD no longer needs a global user dump when the custom users API is available. Legacy HTTP API compatibility and exceptional persistence repair may still enumerate users.
- Panel node-id alias lookup first checks the quota primary key. Disabled-record cleanup and deleted-user quota cleanup select matching storage IDs rather than decoding every document. Deleting by a protocol UUID also removes its quota under the distinct panel primary key.
- The async HTTP path resolves endpoint/auth from the existing parsed config cache rather than reading/parsing the whole config twice synchronously. Credential changes still rotate the HTTP client.
- A timed-out single remove is not automatically repeated. Server/transport errors on a bulk remove do not trigger a retry storm of per-user writes. HTTP transport timeouts are reported as `UPSTREAM_TIMEOUT`, including unknown write outcomes.

Runtime verification and disk-persistence verification remain foreground requirements. An API error or a change that did not persist is not converted into a successful response. Delete uses the inbound mutation lock and checks ownership before mutation; release of an email on other inbounds is limited to the caller's scope.

## Controlled reproduction

With 1,000 unrelated users, a 150 ms artificial system-stats delay, a 500 ms artificial full-user-list delay, and cold readiness state for each operation, the same fake-core/database harness produced:

| Operation | v0.4.309 (ms) | Fixed (ms) | Stats pings before → after | Full-user reads before → after |
| --- | ---: | ---: | ---: | ---: |
| Create | 180 | 71 | 1 → 0 | 0 → 0 |
| Update | 698 | 93 | 1 → 0 | 1 → 0 |
| Delete | 687 | 37 | 1 → 0 | 1 → 0 |

These demonstrate removed dependencies, not production network/core performance. No production host was connected. The regression test also makes system stats and unfiltered user reads sleep for 30 seconds; create/update/delete still finish within a one-second test deadline while checking runtime, persisted config and panel identity. A native `/users/add`, `/users/edit` or `/users/remove` endpoint that is itself slow still needs core-side diagnosis; this change does not conceal that by returning an early success or reducing its timeout.

## Verification

Eight new regression cases cover delayed global endpoints, targeted batch reads, unknown remove outcomes, HTTP timeout classification, real HTTP-client credential rotation without a stats ping, ownership before deletion, and alias cleanup without full document enumeration. The focused Xray/persistence/identity/database/release suite passed 84 tests; three privileged netfilter tests were skipped locally.

Full-suite comparison against v0.4.309: 711 passed on the fixed checkout versus 703 on the baseline, with the same 37 failing test names, five skipped and one deselected on both revisions. The deselected cancellation test already hangs on the baseline. Existing failing tests were retained unchanged.

Existing `X-RUNTIME` response headers and `xray api still waiting` / `xray api call finished` log lines report the actual upstream endpoint and duration if a native core request remains slow. Do not equate this local reproduction with a measured fix of a specific production server's 30-second latency.

## v0.4.311: stop failure amplification

A timed-out/failed runtime verification is no longer treated as an empty inbound.
It must not trigger a complete inbound rewrite. Failed server/transport/auth
responses on batched upserts no longer split into more writes. Delete fails
explicitly when runtime removal cannot be verified, retains panel metadata, and
does not perform another client read after that failed verification. These
changes avoid amplification; they do not make a slow native Xray API fast.

Netinja also needs its panel-side update: route snapshots/replacement and
Telegram delete notices previously ran in its foreground request, even with a
fast Agent DELETE. See NetinjaBot's `docs/client-crud-background.md`.

### Measure the Agent directly

This **really deletes** a client. Use a disposable Xray client. Set the origin
without `/api/v1`; `CLIENT_KEY` can be a protocol UUID or email (URL-encode unusual
path characters). TLS verification remains enabled.

```bash
AGENT_URL='https://AGENT_HOST:8443'
INBOUND_ID='INBOUND_ID'
CLIENT_KEY='CLIENT_UUID_OR_EMAIL'
read -rsp 'Agent token: ' AGENT_TOKEN; printf '\n'
curl --silent --show-error --request DELETE \
  --connect-timeout 5 --max-time 120 \
  --header "Authorization: Bearer ${AGENT_TOKEN}" \
  --dump-header - \
  --write-out '\nHTTP=%{http_code} FIRST_BYTE=%{time_starttransfer}s TOTAL=%{time_total}s\n' \
  "${AGENT_URL%/}/api/v1/cores/xray/inbounds/${INBOUND_ID}/clients/${CLIENT_KEY}"
unset AGENT_TOKEN
```

`X-RUNTIME` is the Agent's server timing; curl `TOTAL` also includes DNS,
connection/TLS and network time. A fast direct DELETE and slow Netinja response
indicate additional panel-side work. Neither local fake-core tests nor this
command establish an end-to-end production SLA.

Validation: full suite 715 passed, 37 failed, 5 skipped, one pre-existing hanging
cancellation test deselected; failure IDs match v0.4.310 exactly. New regressions
cover verification timeout without inbound rewrite, no batch-write fan-out on
write/read timeout, and no second client read or metadata loss after failed
delete verification.

## v0.4.312: client-owned routing and fewer database waits

The panel routing queue from the previous Netinja change is retired. Client
POST/PUT (including batches) accepts `routing.outbound`, `routing.ads_domains`,
and legacy routing identity in the same request as the client data. DELETE can
carry routing in an optional JSON body; bodyless DELETE still cleans up the
client's persisted intent. Omitting routing preserves it; explicit null clears
it. Outbound/ads fields omitted inside a partial routing object are preserved.

Agent saves one atomic intent file per client under `DATA_DIR/client-routing/`.
Files are owner-scoped and private, with alias indexes for panel/protocol IDs and
email. It does not rewrite a global JSON book containing all clients on every
CRUD. Completed deletions are collected. Unchanged intent on quota updates
neither changes the routing generation nor causes another rules rewrite.

A separate loop in `agent work` watches a small wake marker, coalesces bursts,
and applies outbounds, source/interface binds, client rules and ads policy. It
recovers durable state on restart and retries failures. Shared grouped-rule
members, custom rules and routing extras survive migration. Specific/ads rules
stay ahead of client steering and default rules. Private scopes use distinct
managed outbound tags. A stale deletion on an old inbound cannot delete a newer
protocol assignment. Newer intent is not marked applied by an older worker.
Peer-core DNS preparation also runs from Agent egress maintenance and is cached
by interface layout. Netinja needs no routing worker.

Use `GET /api/v1/status/routing?core=xray&client_id=PANEL_ID` for intent status.
CRUD success confirms foreground client data/authentication and durable intent;
it does not claim that pending routing has already become active. Upgrade and
restart both `agent.service` and `agent-worker.service`. Preserve the routing
state directory in filesystem backups.

The supplied production trace spent 1530.1 ms in database spans and 1347.6 ms
waiting for two writer acquisitions, versus 277.1 ms in native remove/verify.
Single-client metadata cleanup and its audit record now share one indexed
transaction: one writer acquisition, one commit, no per-alias ORM lookup loop.
The query-plan regression verifies indexed client lookup. Partial batch deletion
also retains failed clients' metadata rather than deleting every requested key.
Internal routing/quota metadata survives until persistence, while the public
client identity response stays narrow.

Local regressions verify these behaviors; they do not establish production
latency. Re-run the direct curl timing command after upgrading both services and
compare `db.query`, `db.wait`, and total time with the supplied trace.
