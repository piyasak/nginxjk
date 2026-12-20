# Requirement → test matrix

Evidence types:
- **live-local**: real processes on loopback. That means the Pingora proxy binary, PostgreSQL 16, the controller HTTP API and agent mTLS listener, and HTTP backends (fixtures, but real sockets).
- **fixture**: Swarm behaviour comes from the agent's `FixtureSwarm` adapter, which is always labelled simulated. These tests do not reach a real Docker or Swarm API.
- **unit**: pure logic.
- **browser**: Playwright with Chromium against the built console and a live-local stack.
- **not verified**: no evidence collected yet. The reason is given in the Gap column.

All tests listed passed in this environment: on 2026-12-18 (`make lint`, `make test`, `make e2e`, `make restore-drill`) and again on 2026-12-19 after D-023 (`make lint`, `RUSTGATE_REQUIRE_PEBBLE=1 make test`, `make e2e`, `make check-openapi`). `make test` sets `RUSTGATE_REQUIRE_DB=1`, so no database test can silently skip.

Test locations: `apps/proxy/tests/{proxy_path,tls_ws,pq_tls}.rs`, `crates/pqtls/src` (unit), `apps/controller/tests/*.rs`, `crates/*/src` (unit), `apps/{agent,collector,controller}/src` (unit), `frontend/tests/unit/*.test.ts`, `frontend/e2e/workflows.spec.ts`.

## Console (UI)

| ID | Tests | Evidence | Gap |
|---|---|---|---|
| UI-01 | e2e `UI-01 bootstrap…`. The Overview shows gateway revision, proxy and sync state with observation time, and per-route 15-minute request count, 5xx count, p95 and healthy/total targets. It also shows cluster quorum and freshness, open alerts and incidents, pending changes and expiring certificates. Unknown values render as `—`/`?` or `unknown` (`stateClass` unit tests: "never renders unknown or stale state as healthy") | browser, unit | Partial. No requests/s rate (15-minute counts instead), no desired/running task totals or last-event time on the Overview (they are on Swarm and Security), no critical-only incident count, and no cluster or time filter |
| UI-02 | e2e `UI-02/PX-01…` (create, simulate, publish, real response). Topology graph domain → route → service → tasks → nodes (`/api/v1/topology`) | browser, live-local | No side panel with releases, logs and alerts; VIP task attribution is shown as candidates only |
| UI-03 | All nine sections are present (`App.vue` nav, permission-filtered). e2e visits Routes, Upstreams, Changes, Swarm, Security, Incidents and Settings, and deep-links `/changes/:id` across browser contexts. Unit tests cover `ChangeDetailView` states and `ErrorBanner` (role=alert) | browser, unit | Overview and Certificates are not opened by e2e. Loading and retry states are minimal (errors are shown, retry happens on the next refresh). Keyboard and accessibility were not formally audited |

## Proxy

| ID | Tests | Evidence | Gap |
|---|---|---|---|
| PX-01 | `px01_matching_rules_and_unknown_host`, `m1_not_ready_until_snapshot_then_round_robin_two_backends`, domain `px01_*` (8), e2e `UI-02/PX-01` | live-local, unit, browser | — |
| PX-02 | `px02_health_removal_restore_and_503`, `px02_502_on_connection_failure_504_on_timeout_no_replay`, `px02_request_body_limit`, `px02_websocket_survives_snapshot_swap`, domain `px02_*` (3) | live-local | — |
| PX-03 | `px03_sni_rotation_and_https_redirect`, `px03_certificate_upload_publish_and_rotation`, domain `px03_*` (4); ACME: see WS-02 | live-local | ACME verified against a local Pebble CA only, never against Let's Encrypt |
| PX-04 | `px04_cidr_rate_limit_and_forged_forwarding`, domain `px04_*` (4) | live-local | — |
| PX-05 | unit `px05_simulation_explains_route_policy_and_rewrite`, `px05_forged_xff_ignored_in_simulation`, `m1_…` (simulation does no I/O), e2e simulate step | unit, live-local, browser | — |
| PX-06 | `m1_route_publish_reject_and_rollback_through_real_proxy`, `px06_rejected_snapshot_keeps_active_revision`, `px06_execute_is_idempotent`, `restart_loads_verified_snapshot_and_refuses_corrupt_one`, `qg_proxy_continuity_through_updates_and_controller_stop` | live-local | — |

## Swarm

| ID | Tests | Evidence | Gap |
|---|---|---|---|
| SW-01 | `sw_enroll_inventory_scale_drain_rollout_rollback_demo` (enrollment, token reuse, mTLS, revocation), `sw01_stale_after_90s_retains_inventory_and_blocks_writes_sw02_service_pool`, `sw01_pilot_refuses_simulated_inputs`, e2e `SW-01` (real agent binary enrolls over mTLS) | live-local mTLS + fixture inventory | Real Docker inventory is covered only by `live_swarm_inventory_scale_and_drain` (**not run**: no disposable lab Swarm here) |
| SW-02 | `sw01_stale_after_90s_…_sw02_service_pool` (Swarm pools reference discovered services and ports only), e2e `SW-01` (draft route from service and port) | fixture, browser | Overlay reachability against a real Swarm was not verified |
| SW-03 | domain `sw03_scale_validation`, `sw03_convergence`, `sw_enroll_…` (scale job converges), e2e `SW-01` (approved scale 2→3) | fixture, browser | Live scale is covered only by `live_swarm_…` (not run) |
| SW-04 | domain `sw04_rejects_manager_and_stale`, `sw04_capacity_checks`, agent `fixture_drain_moves_tasks_off_node`, `sw_enroll_…` (preview, approval, activate) | fixture, unit | Live drain is covered only by `live_swarm_…` (not run) |
| SW-05 | domain `sw05_majority_formula`, `sw05_three_manager_fixture`, `sw05_unknown_state_blocks_mutation` | unit | — |
| SW-06 | unit `sw06_pinned_digest_required`, `sw_enroll_…` (update + rollback to previous spec) | fixture | A real rolling update and pause-on-failure were not verified |

## SOC

| ID | Tests | Evidence | Gap |
|---|---|---|---|
| SOC-01 | `soc_falco_to_alert_dedupe_redaction_and_signed_webhook` (collector → mTLS → alert), `soc01_demo_scenario_is_labelled_and_redacted`, contracts `soc01_rejects_invalid_envelopes`, rules `normalizes_shell_alert_and_redacts` | live-local (fixture Falco lines) | Not run against a live Falco daemon or live Docker events |
| SOC-02 | `soc_falco_…` (search, cursor, scope), collector `soc02_spool_*` | live-local, unit | — |
| SOC-03 | rules: all 8 tests; `cfg01_out_of_band_proxy_change_detected`, `swm01_exp01_inventory_change_detection_demo`, `tel01_missing_heartbeat_opens_coverage_gap`, `ac03_…` (AUTH-01) | live-local, fixture | WEB-01 is covered by the rules unit test only |
| SOC-04 | `soc04_incident_lifecycle_and_append_only_history`, domain `soc04_*` (3), e2e `SOC-01` | live-local, browser | — |
| SOC-05 | `soc_falco_…` (HTTPS webhook, HMAC, retry to delivered), controller unit `soc05_*` | live-local | — |
| SOC-06 | `soc04_…` (time to resolution, open by severity), `tel01_…` (coverage), e2e `SOC-01` (TTR shown) | live-local, browser | — |

## Detection rules

| Rule | Tests |
|---|---|
| AUTH-01 | `ac03_sessions_throttling_csrf_and_auth01`, rules `auth01_and_web01_thresholds` |
| CFG-01 | `cfg01_out_of_band_proxy_change_detected` |
| RUN-01 | `soc_falco_…`, rules `run01_requires_monitored_container`, `soc01_demo_scenario…` |
| SWM-01 | `swm01_exp01_inventory_change_detection_demo`, rules `approved_changes_do_not_alert` |
| EXP-01 | `swm01_exp01_inventory_change_detection_demo` |
| TEL-01 | `tel01_missing_heartbeat_opens_coverage_gap` |
| WEB-01 | rules `auth01_and_web01_thresholds` (threshold logic only) |
| CERT-01 (extra) | rules `soc03_catalog_has_prd_rules_plus_cert_expiry` |

## Access control, change control and operations

| Area | Tests |
|---|---|
| RBAC, scopes, denials audited | `ac01_…`, domain role tests (6), e2e `AC-02` (viewer gets 403 on routes) |
| Two-person approval, digest binding, expiry, drift | `ap01_…`, domain approval tests (7), e2e `AP-01`, unit `ChangeDetailView` (4) |
| Sessions, CSRF, throttling | `ac03_…`, unit `argon2id_roundtrip`, `tokens_are_random` |
| Audit trail | `ac01_…`, `soc04_…` (append-only), e2e `AU-01` |
| Health endpoints | `ops01_liveness_and_readiness_endpoints` |
| UX-01 first-run guidance (beyond P0; from `docs/ux/first-run/`) | `ux01_only_loopback_and_private_refusals_are_approvable` (domain); `ux01_pool_reports_unapproved_targets_until_the_network_is_approved` (live-local: IP-literal warnings on create/list/get/patch, suggested `/32` only when approvable, cleared after approval, viewer still 403); unit `first-run.test.ts` (10: checklist state, links, hide, lifetime; warnings never offer to approve forbidden addresses) and `patterns.test.ts` (every input `pattern` compiles with the `v` flag); e2e `UX-01` (checklist, network warning → pre-filled Settings → saved, phone menu at 390 px with no horizontal overflow) |
| IM-01 nginx import (beyond P0) | `rustgate-nginx-import`: 4 parser tests (limits, quotes, line numbers) and 12 `im01_…` analysis tests on `tests/fixtures/nginx/site.conf` and inline files, including `im01_authenticated_locations_are_blocked` (auth inherited from `http`/`server`, `off` lifts it, `ssl_verify_client on`/`optional`); `im01_nginx_import_creates_drafts_that_publish_and_serve` (live-local: viewer 403, line-numbered errors, approved-network and certificate context, digest and blocked-row refusals including an `auth_basic` location (409 `import_blocked`), atomic apply, publish, real traffic with prefix stripped, audit without secrets); unit `ImportView` (4); e2e `IM-01` (upload, map, SSL, other, create drafts) |
| PQ-01 ML-KEM-768 shared policy and agent channel (beyond P0; D-020) | `crates/pqtls` unit (6): hybrid first in both policies; PQ-only peers negotiate `X25519MLKEM768`; PQ-only refuses a classical client; pq-preferred uses the hybrid or falls back to X25519; an mTLS client certificate is verified over the hybrid; the pinned-leaf probe client accepts only its leaf. `pq01_agent_listener_requires_ml_kem_768` (live-local: hybrid negotiated, a classical-only client refused). Every `m3_swarm` test enrolls and syncs over the PQ-only channel. Passed 2026-12-19 |
| PQ-02 proxy public HTTPS and upstream TLS | `pq02_public_https_prefers_ml_kem_and_keeps_classical_fallback` (live-local, real proxy binary: rustls PQ client → `X25519MLKEM768`; classical TLS 1.3 and TLS 1.2 clients → `x25519`, still served; `tls_group` in the access log); `pq02_pq_only_listener_refuses_classical_clients`; `pq02_upstream_tls_negotiates_ml_kem` (PQ-only TLS backend serves through the proxy); `pq02_rejects_unknown_kx_policy`. Gap: real browsers were not tried; the clients are rustls with explicit group lists |
| PQ-03 controller → proxy admin link | `pq03_admin_listener_is_pq_only_tls` (live-local: PQ client 200, token still required, classical and plain HTTP refused, pinned healthcheck passes and fails on a different certificate); unit `pq03_admin_link_requires_tls_off_loopback`. Every controller integration test, `make e2e` and `make restore-drill` publish over `https://` with the admin CA. The live check of `scripts/gen-admin-tls.sh` output had the healthcheck pass and host curl (OpenSSL 3.0, no ML-KEM) refused. Gap: the Compose stack (`admin-ca`/`admin-tls` secrets) was validated with `docker compose config` only |
| PQ-04 outbound clients | `soc_falco_to_alert_dedupe_redaction_and_signed_webhook`: the receiver accepts only `X25519MLKEM768`, so a delivered webhook proves the controller offers it. Health checks and the pool probe use the same process default but have no dedicated test. PostgreSQL TLS is not verified (no TLS on the local database) |
| WS-01 Websites API (beyond P0; D-022) | unit `ws01_*` (5: server parsing and display, host clean-up, prefix and server issue codes, site digest). `ws01_site_wizard_saves_drafts_that_go_live_and_edit_safely` (live-local: viewer may read but not save, check issue codes, atomic save, `site_exists`, a developer saves but cannot publish, publish and real traffic, edit reusing and archiving `site-` pools, stale digest 409, prefix swap, wrong-host certificate refused, HTTPS-only 308, rename, delete with pending removal, audit) |
| WS-02 Automatic HTTPS (beyond P0; D-023) | proxy unit `ws02_acme_answers_*` (2: token and answer validation, expiry, cap, unknown tokens fall through); controller unit `ws02_*` (3: directory parsing, error codes, untrusted CA text) and `valid_email`. `ws02_automatic_https_issues_serves_and_renews_with_pebble` (**live-local against Pebble 2.10.3 + challtestsrv**, not Let's Encrypt: terms required and audited, permissions, order → HTTP-01 answered by the real proxy → certificate stored with `source=acme`, HTTPS served with the Pebble root, `renew_due` makes version 2 that is live only after publish, `certificate.renewed` event, unreachable gateway reported as `acme_unreachable`). Skips without `target/pebble`; `RUSTGATE_REQUIRE_PEBBLE=1` makes that a failure. Gap: real Let's Encrypt (staging or production) and a public port 80 were not tried |
| WS-03 Websites console, map editor, Thai/English | unit `websites.test.ts` (15: dictionary key parity and switching, draft → API input, issue field mapping, rename and Swarm paths, SAN matching, moving servers, map layout without overlaps, map render and drop events, Go live outcomes for development, production approval, forbidden and invalid, HTTPS chooser falls back from Automatic when ACME is off); e2e `WEB-01` (wizard, two paths with prefix removal, production Go live stops for approval, independent approver, execute, real traffic on both paths, Live badge), `WEB-02` (drag a new server from the palette onto a path, drag a server to another path, upload a certificate, HTTPS only, approval, HTTP answered with 308), `WEB-03` (switch to Thai and back) |
| SITE-01 project landing page (beyond P0; D-025) | `scripts/site-check.mjs` (`make site-check`, CI): static page in Chromium at desktop and phone sizes, English and Thai; no console errors, no requests off 127.0.0.1, no broken images, no horizontal overflow, every key has a Thai string, copy button, language kept after reload, Buy Me a Coffee buttons hidden for a blank or invalid username and shown for a valid one. Fixture-free and local; publishing to GitHub Pages is not verified |
| Section 7: proxy continuity | `qg_proxy_continuity_through_updates_and_controller_stop` (scaled; `make qg-full` runs the full sizes) |
| Section 7: alerting | `qg_alerting_latency_and_replay_dedupe` (scaled; full sizes via `make qg-full`) |
| Section 7: recovery | `scripts/restore-drill.py` (`make restore-drill`) |
| Section 9 sign-off | Partly automated by e2e and the drill. See `docs/pilot-report.md` for each step |

## Not verified in this environment

`docs/lab-testing.md` gives the steps to verify each item below in GitHub Codespaces or a disposable cloud lab, with a results table. Mark checks that pass there as **live-lab**.


- `live_swarm_inventory_scale_and_drain` needs a disposable lab Swarm. Run it with `make test-swarm` and the guards described in `scripts/test-swarm.sh`.
- The Docker images and the Compose stack were not built or run, because Docker was deliberately not contacted. The Compose file was validated offline (`docker compose config` with no daemon).
- Section 7 performance targets need a dedicated 4 vCPU / 8 GiB host and a load generator. None was run.
- Section 7 gates at full size (`make qg-full`) were not run. The scaled versions were.
- A live Falco daemon and live Docker events were not tested.
- Automatic HTTPS against real Let's Encrypt (staging or production) needs a public domain and port 80. It was deliberately not tried; WS-02 uses a local Pebble CA.
