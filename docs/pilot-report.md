# Pilot report (PRD sections 7 and 9)

Date: 2026-12-18. Environment: a shared Linux x86_64 cloud container (Rust 1.97, Node 22, PostgreSQL 16 running locally with `fsync=off`, Chromium 1243 for Playwright). No Docker daemon was used, and no lab Swarm was available.

The numbers below come from this environment. They show that the mechanisms work. They are **not** the dedicated-host measurements that section 7 calls for.

## Section 7: quality gates

### Proxy continuity: `qg_proxy_continuity_through_updates_and_controller_stop`

The scaled run is part of `make test`. `make qg-full` runs the PRD sizes (100 valid and 20 invalid updates, 10,000 requests, a 5-minute WebSocket); it was not run here.

| Measure | Result (scaled run) |
|---|---|
| Valid revisions published during load | 12 |
| Invalid revisions refused (`revision_not_valid`) | 4 |
| HTTP requests to the stable route during updates | 4,865, **0 failures** |
| WebSocket held across all updates | 40 messages over 8 s, **0 failures** |
| Controller process killed, then requests to the stable route | 1,003, **0 failures**; the churn route still served |

Raw output: `QG_RESULT {"valid_updates":12,"invalid_rejected":4,"requests":4865,"request_failures":0,"ws_messages":40,"ws_failures":0,"controller_stopped_requests":1003,"controller_stopped_failures":0,…}`

### Alerting: `qg_alerting_latency_and_replay_dedupe`

The scaled run used 100 events/s for 10 s through the real mTLS collector endpoint. The full run (`make qg-full`) uses 100 events/s for 10 minutes and was not run here.

| Measure | Result | Target |
|---|---|---|
| Events sent | 1,000 at a measured 99.99 events/s | 100/s |
| Receipt → evidence persisted, p50 / p95 / max | 1.1 ms / 2.5 ms / 5.7 ms | p95 < 10 s |
| Full replay | 1,000 of 1,000 reported duplicate | all duplicate |
| Duplicate evidence links | **0** | 0 |

Latency is measured from `events.received_at` to `alert_evidence.added_at`, because rule evaluation runs inside the ingest transaction. Webhook delivery is asynchronous and is not included.

### Performance (p95 overhead under 5 ms at 1,000 req/s)

**Not measured.** This gate needs a dedicated 4 vCPU / 8 GiB proxy host and a load generator, and a shared container would give misleading numbers.

To run it on the pilot host, start the proxy with a published route to a 1 KiB fixture backend. Then use a keep-alive load generator (for example `wrk2 -R1000 -d10m`), first directly against the backend and then through the proxy. Record the hardware, the error counts and the latency distribution, and test TLS separately.

### Identity

Implemented as specified and covered by `ac03_sessions_throttling_csrf_and_auth01`, `argon2id_roundtrip` and e2e `AC-02`:

- Argon2id password hashes
- HttpOnly, SameSite=Strict, Secure cookies
- 30-minute idle and 12-hour absolute session expiry
- server-side revocation on logout and on user disable
- CSRF double submit on mutations
- login throttling
- no default passwords
- redaction before persistence

### Recovery: `make restore-drill`

| Step | Result |
|---|---|
| Source: publish revision 1 (backend a), then revision 2 (backend b) | done |
| Backup: `pg_dump -Fc`, master key, proxy token, proxy state | 0.07 s |
| Source stack stopped; restore into a separate database, directory and port set | — |
| Restore start → proxy serving revision 2 and controller ready | **0.78 s** |
| Login, active revision = 2, audit log continuous (15 entries before, 16 after) | pass |
| Rollback to revision 1 after the restore (published as revision 3) | job succeeded; backend a served |

Raw output: `RESTORE_RESULT {"backup_secs":0.07,"restore_to_serving_secs":0.78,"active_revision_restored":2,"served_after_restore":"fixture backend b","audit_entries_before_backup":15,"audit_entries_after_restore":16,"rollback_job":"succeeded","active_revision_after_rollback":3,"served_after_rollback":"fixture backend a"}`

The drill database is small. A restore of the pilot database will take longer; measure it on the pilot host.

### Delivery

Run on 2026-12-18:

| Check | Result |
|---|---|
| `cargo fmt --check` | pass |
| `cargo clippy -D warnings` | pass |
| `cargo test --workspace` | 103 tests passed (live Swarm test ignored by design) |
| `vue-tsc` | pass |
| eslint | pass |
| vitest | 23 passed |
| `vite build` | pass |
| Playwright | 8 workflows passed |
| `check-openapi` | pass |
| restore drill | pass |

Locked builds use `Cargo.lock`, `package-lock.json` and `--locked`. Skipped items are listed below.

## Section 9: end-to-end sign-off

| Step | Status | Evidence |
|---|---|---|
| 1. Bootstrap the admin; create an operator and an analyst; the analyst gets 403 on scale | **Automated** | e2e `UI-01`, `AC-01`; `sw01_stale_after_90s_…` (analyst scale → 403); `ac01_roles_enforced_server_side_and_denials_audited` (analyst route write → 403); domain `analyst_cannot_scale` |
| 2. Connect the test Swarm, preview the discovered endpoint, publish an HTTPS route, real upstream response with a request ID | **Partly**. Fixture Swarm only | e2e `SW-01` (draft route from service); `px03_certificate_upload_publish_and_rotation` (HTTPS through the real proxy); request IDs are covered by the proxy tests. A real Swarm needs `make test-swarm` on a lab cluster |
| 3. Conflicting configuration keeps the current revision serving; a corrected production change is approved by a different account | **Automated** | `m1_route_publish_reject_and_rollback_through_real_proxy`, `ap01_…`, e2e `AP-01` |
| 4. Scale a replicated service from 2 to 3 and watch the tasks converge; disconnect telemetry and see a stale warning and blocked changes | **Automated on fixtures** | e2e `SW-01`, `sw_enroll_…`, `sw01_stale_after_90s_…`, `tel01_missing_heartbeat_opens_coverage_gap` |
| 5. Replay an event twice: one alert, one evidence record, simulated label; link, assign, document, resolve | **Automated** | `soc_falco_to_alert_dedupe…`, `qg_alerting_latency_and_replay_dedupe`, e2e `SOC-01` |
| 6. Roll back the route, stop the controller, and the proxy still serves the restored revision | **Automated** | `m1_…` (rollback), `qg_proxy_continuity_through_updates_and_controller_stop`, restore drill |

## Known limitations and incomplete items

1. **Live Swarm not verified.** All Swarm evidence comes from the always-simulated fixture adapter. The real Docker adapter (bollard 0.19) compiles, and the parts that don't touch the network are unit-tested. `live_swarm_inventory_scale_and_drain` is ready, but it needs a disposable lab cluster.
2. **Docker images and the Compose stack were not built or run.** Docker was deliberately not contacted. The Compose file passes offline `docker compose config`.
3. **No performance measurement on dedicated hardware** (see above), and the full-size quality gates were not run.
4. **Console gaps:**
   - The Overview has no requests/s, cluster or time filters, task totals or last-event time.
   - Topology has no side panel with releases, logs and alerts.
   - Loading and retry states are minimal.
   - No formal accessibility audit.
5. **WEB-01 is tested at the rule level only.** No live-traffic test drives a route to a 5% 5xx share.
6. **No live Falco daemon or live Docker events.** The collector was tested with Falco JSON fixtures.
7. **Single controller.** No HA. The proxy admin channel uses a bearer token on an isolated network, not mTLS (D-002).
8. **Moderate npm audit findings in development-only dependencies.** They do not affect the shipped bundle.
