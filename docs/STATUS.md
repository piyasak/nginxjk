# RustGate status log

This is the resume point for future sessions. `docs/test-matrix.md` lists the evidence for each requirement, and `docs/pilot-report.md` holds the measurements and limitations.

## Milestones

| Stage | State | Exit evidence |
|---|---|---|
| M0 | done | Workspace, migrations, one-time loopback bootstrap (also `rustgate-controller bootstrap-admin`), `/healthz` and `/readyz`, Makefile, CI workflow, Compose (validated offline only). Unauthorized routes fail: `ac01_…`, e2e `AC-02` |
| M1 | done | `m1_route_publish_reject_and_rollback_through_real_proxy` (two fixture backends, invalid draft leaves the route unchanged, rollback), e2e `UI-02/PX-01` |
| M2 | done | PX-01..PX-06 live-local tests, `ap01_…`, `ac01_…`, `ac03_…`, continuity quality gate |
| M3 | done on fixtures | SW-01..SW-06 on the fixture adapter plus mTLS enrollment. The live lab Swarm is **not run**; the test exists (`make test-swarm`) |
| M4 | done | SOC-01..SOC-06, all eight rules, UI-01..UI-03 (with partial gaps listed in the matrix), seeded demo events and live-local collector events |
| M5 | done, with listed gaps | Threat model, operator guide, restore drill, test matrix, pilot report, scaled section 7 gates |

## Log

- 2026-12-18: Inspected the repo; it contained only the PRD, CLAUDE.md and START-HERE.md. Toolchain: Rust 1.97, Node 22, PostgreSQL 16 binaries, Docker client (no daemon; never auto-connected).
- Domain, contracts and proxy crates: `cargo test -p rustgate-domain` → 50 passed; `rustgate-contracts` → 6; `rustgate-proxy` → 11 (real Pingora process).
- Controller, agent (mTLS, fixture and Docker adapters) and collector (bounded spool) built. Controller integration tests run against a disposable PostgreSQL (`RUSTGATE_REQUIRE_DB=1`).
- Vue console (11 views) with types generated from the OpenAPI document; vitest unit tests.
- `scripts/local-stack.sh` (no Docker), Playwright workflows, built-in demo SOC scenario. Fixed: SimBadge was never rendered, so simulated data went unlabelled in some views.
- Deployment: Dockerfile (non-root, locked), Compose with segmented networks, healthcheck subcommands, `bootstrap-admin`, CI, guarded live Swarm test.
- Quality gates and restore drill added. SOC metrics gained time to resolution and open alerts by severity. Console gained route-from-service, duplicate route and UTC event search. Added the stale-inventory and analyst-403 integration test.

- nginx import (IM-01, requested after M5; beyond P0): `crates/nginx-import` parser and analyzer, `POST /api/v1/imports/nginx/analyze|apply`, console **Import nginx** with the in → out map, SSL/TLS and Other settings tabs. D-018 records the mapping rules, and T21 covers untrusted input.
- First-run usability review (`docs/ux/first-run/`). It walked the local pilot stack from bootstrap to live traffic with a scripted Playwright run, plus a second run that skipped Gateway networks, and captured 28 screenshots. Result: 5 screens and 20 required actions to first traffic. 13 findings: H1 hidden approved-networks prerequisite, H2 empty Overview gives no starting point, H3 sidebar doesn't collapse at 390 px, and M1 an invalid username `pattern` under the `v` flag. None fixed yet.

## Last full verification (2026-12-18)

| Command | Result |
|---|---|
| `make lint` (fmt, clippy -D warnings, vue-tsc, eslint) | pass |
| `make test` | Rust: 119 passed, 1 ignored (live Swarm, by design), including 16 nginx-import tests. Frontend: 27 passed |
| `make e2e` | 9 Playwright workflows passed, including `IM-01` |
| `make check-openapi` | regeneration is stable; no drift once committed |
| `make restore-drill` | pass; restore to serving in 0.78 s |
| `scripts/test-swarm.sh` without lab configuration | refuses with exit 2, as intended |

## Blocked or not run, and how to finish

| Item | Why it was not run | Command to run it |
|---|---|---|
| Live Swarm (SW-01/03/04 against real Docker) | No disposable lab cluster; the developer's Docker must not be touched | `RUSTGATE_TEST_SWARM_HOST=tcp://<lab>:2375 RUSTGATE_TEST_SWARM_CONFIRM=disposable make test-swarm` |
| Docker image build and Compose run | Docker deliberately not contacted | `make compose-demo`, then the README checks |
| Full-size section 7 gates | Takes about 12 minutes; the scaled versions pass | `make qg-full` |
| Proxy performance gate | Needs a dedicated 4 vCPU / 8 GiB host | See `docs/pilot-report.md` |
| Live Falco and Docker events | No Falco daemon here | `rustgate-collector run --input /var/log/falco/events.json` on a lab node |

## Next tasks

1. Run the live Swarm test and the Compose stack on a disposable lab, and record the results in the matrix.
2. Close the console gaps: Overview filters and totals, the topology side panel, loading and retry states, an accessibility pass.
3. Run the performance gate on the pilot host.
4. First-run UX follow-ups from `docs/user-journey.md` and the review in `docs/ux/first-run/` (H1–H3 and M1 first): an Overview checklist, a network warning when a pool is saved, a responsive nav, the username pattern fix, a publish step bar, a hint naming the bootstrap CLI, an approval countdown, copy buttons for one-time secrets.
5. nginx import follow-ups: follow `include` when several files are uploaded together, per-row host override for catch-all servers, and an option to keep nginx `backup` servers once RustGate supports standby targets.
