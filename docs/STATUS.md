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
- First-run fixes (UX-01, D-019):
  - H1: pool responses carry `network_warnings` (IP targets checked with the proxy's own rule). Upstreams shows them with a pre-filled, never auto-saved approve link, and invalid revisions explain the fix.
  - H2: Overview first-run checklist and *waiting for first publish*.
  - H3: menu and scrolling tables under 760 px.
  - M1: the username `pattern` now compiles under the `v` flag.
  - Re-captured on fresh stacks into `docs/ux/first-run/img/after-*`. M2–M6 and L1–L4 are still open.
- Post-quantum TLS (PQ-01..PQ-04, D-020; requested after M5). The user chose the hybrid X25519MLKEM768, PQ-preferred with classical fallback for public HTTPS, and TLS on the admin link.
  - New `crates/pqtls` holds the pq-only and pq-preferred policies. rustls moved from ring to aws-lc-rs, and every binary installs pq-preferred as the process default.
  - Agent and collector mTLS is PQ-only.
  - The proxy's vendored OpenSSL 3.6.3 sets the groups on the public listener (`--tls-kx`) and on upstreams, and the access log gains `tls_group`.
  - The controller → proxy admin API is now PQ-only TLS (`--admin-tls-cert/key`, `RUSTGATE_PROXY_ADMIN_CA_FILE`, `scripts/gen-admin-tls.sh`). Plain HTTP is refused off loopback, and the healthcheck is pinned TLS.
  - Compose, the local stack and the controller test harness all run the TLS link.
  - Notes: OpenSSL logs the classical group as `x25519` (lower case). The first `make restore-drill` attempt failed because port 38088, which is inside the Linux ephemeral range, was briefly in use; the rerun passed.

- Security review of the branch (`/security-review`): no findings at the reporting bar. The one hardening note is acted on: nginx import now blocks mappings with authentication in effect (`auth_basic`, `auth_request`, `auth_jwt`, `ssl_verify_client`) instead of only flagging them, so a protected location can't become an open route (D-018, T21).

- One-command install (D-021): `./install.sh` (also `make install`) checks Docker, creates the secrets, builds and starts the Compose stack, waits for the controller and creates the first administrator with a random password in `deploy/secrets/admin-password`. `--demo` starts the labelled demo instead. Verified against a fake `docker` CLI (test double in the scratchpad, no daemon contacted): fresh install, re-run keeps the admin, existing users, demo, Docker missing or not running, bad username. **Not run against real Docker**: the image build and Compose start are still unverified here (see Blocked).

- Websites for non-specialist customers (D-022, D-023), on request: "the customer must use the UI like a workflow that can configure with workflow maps". Choices made with the user: both a guided wizard and a drag-and-drop map editor; automatic HTTPS plus upload; one Go live button that still needs approval on production; Thai/English switch on the new screens.
  - WS-01 `/api/v1/sites` (list, get, check, save, delete) over the existing route and pool drafts; `m7_sites` live-local.
  - WS-02 automatic HTTPS: ACME HTTP-01 answered by the proxy, opt-in via `RUSTGATE_ACME_DIRECTORY`, terms accepted by an administrator, renewal goes live with the next publish; `m8_acme` live-local against a local Pebble CA (`scripts/pebble-local.sh`). **Real Let's Encrypt was not contacted.**
  - WS-03 console: Websites list with a map per site, 4-step wizard with live map, map editor, Settings → Automatic HTTPS, Thai/English. Screenshots in `docs/images/websites-*.png`. Fixed after reviewing them: the map now scales to fit its panel (servers were cut off), the editor no longer overflows the window, and the HTTPS step moves off a disabled "Automatic" so Next is never blocked without a reason.
  - e2e `WEB-01..03`: wizard → production approval → independent approver → execute → real traffic; drag and drop, certificate upload, HTTPS-only 308; Thai switch.

- Restore drill flake fixed (PR #4 CI): one of two CI runs on the same commit failed with `timed out waiting for http://127.0.0.1:38188/readyz`. The drill's fixed ports (38080–39280) were inside Linux's ephemeral range (32768–60999), so an outbound connection can briefly hold one; holding 38188 locally reproduced it (`binding 127.0.0.1:38188: Address already in use`). The drill now uses 26080–27280 (`RUSTGATE_DRILL_PORT_BASE`), prints each component's log tail when a stack doesn't become ready, and force-stops a stack that ignores SIGTERM. CI now uploads `.data/**/*.log` on failure (`include-hidden-files: true`); before, no logs were uploaded.

## Last full verification (2026-12-19, after D-023)

| Command | Result |
|---|---|
| `make lint` | pass |
| `RUSTGATE_REQUIRE_PEBBLE=1 make test` | Rust: 148 passed, 1 ignored (live Swarm, by design), including `ws01_site_wizard_…` and `ws02_automatic_https_…_with_pebble`. Frontend: 55 passed |
| `make e2e` | 13 Playwright workflows passed, including `WEB-01`, `WEB-02`, `WEB-03` |
| `make check-openapi` | pass |

`make restore-drill` was not re-run after D-022/D-023 (no change to backup or restore paths; last pass below).

## Previous full verification (2026-12-19, after D-020)

| Command | Result |
|---|---|
| `make lint` (fmt, clippy -D warnings, vue-tsc, eslint) | pass |
| `make test` | Rust: 135 passed, 1 ignored (live Swarm, by design), including the nginx-import auth-blocking test, 13 PQ tests (6 pqtls unit, 1 agent listener, 5 proxy `pq_tls`, 1 admin-link unit), 16 nginx-import tests and 2 UX-01 tests. Frontend: 40 passed |
| `make e2e` | 10 Playwright workflows passed, including `IM-01` and `UX-01`, with the stack on the PQ-only admin link |
| `make check-openapi` | regeneration is stable; no drift once committed |
| `make restore-drill` | pass; restore to serving in 1.23 s (pilot profile, PQ-only admin link) |
| `docker compose -f deploy/compose.yaml config -q` with `DOCKER_HOST` pointed at a missing socket | pass (parsed offline; no daemon contacted) |
| `scripts/test-swarm.sh` without lab configuration | refuses with exit 2, as intended |

- Landing page and license (D-025), on request: "landing page, study and copy strategy with open source and donate coffee". Choices made with the user: Buy Me a Coffee, GitHub Pages, English + Thai, Apache-2.0.
  - `LICENSE` added (official Apache-2.0 text; matches `license = "Apache-2.0"` in `Cargo.toml`).
  - `site/`: static page (HTML, CSS, JS, WebP screenshots from `docs/images/`), strict CSP, no requests to other hosts, Thai/English switch kept in `localStorage`, copy buttons for the install commands. The Buy Me a Coffee username is one setting (`CONFIG.buyMeACoffee`), currently empty, so the coffee buttons are hidden.
  - `docs/landing-strategy.md`: audience, page patterns, donation approach, copy rules, privacy, measuring success.
  - `make site-check` (`scripts/site-check.mjs`, also a CI step): Chromium at desktop and phone sizes in both languages; fails on console errors, outside requests, HTTP errors, broken images, horizontal overflow, missing Thai strings, a broken copy button, an unkept language choice, or a coffee button shown for a blank or invalid username. Run here: passed. It failed as expected when the overflow fix was reverted and when an external image was added. Found and fixed while checking: on phones the page was wider than the screen (the install command widened the one-column grid).
  - `.github/workflows/pages.yml` deploys `site/` on pushes to main. **Not run**: Pages is not enabled on the repository yet (Settings → Pages → Source: GitHub Actions).

- Editions and pricing plan, on request: `docs/editions-and-pricing.md`. A proposal only: everything released stays Apache-2.0; paid editions (Business, Partner, Enterprise) are aimed at organizations and service providers; prices are hypotheses to test; licences verified offline and an expired licence never stops traffic. No paid feature is built, and the landing page wording is unchanged until a paid edition exists.
- Landing page published: the owner enabled GitHub Pages (Source: GitHub Actions) and re-ran the `pages` workflow; all steps passed and the `github-pages` deployment reports success at https://piyasak.github.io/nginxjk/ (checked through the GitHub API; this environment cannot open that host).
- Workflow actions updated to their current major versions, which run on Node.js 24 (GitHub warned that the Node.js 20 versions are deprecated): `checkout` v7, `setup-node` v7, `upload-artifact` v7, `configure-pages` v6, `upload-pages-artifact` v5, `deploy-pages` v5. `Swatinem/rust-cache@v2` already resolves to a Node.js 24 release. Versions were checked on each action's releases page and `action.yml`. The checkout v7 change that blocks fork code applies only to `pull_request_target` and `workflow_run`, which these workflows don't use.
- Buy Me a Coffee username set to `JKWEBNGINX` (given by the owner): `CONFIG.buyMeACoffee` in `site/app.js`, and `.github/FUNDING.yml` for the repository's Sponsor button. `make site-check` now reads the configured username and checks that both coffee buttons show and link to https://www.buymeacoffee.com/JKWEBNGINX, and still checks that a blank or invalid username hides them. Run here: passed; it failed as expected when the buttons were forced hidden. Not checked: that the Buy Me a Coffee page itself exists, because this environment can't reach that site.
- Reaching RustGate from another computer (D-026), after an install on Linux couldn't be reached from another PC (everything is published on 127.0.0.1 by design). The console stays on loopback: the installer prints an SSH tunnel command and the README and `docs/operations.md` §2a explain it. Websites can be served to the local network with `./install.sh --lan <address>|auto` (`deploy/compose.lan.yaml`, proxy ports only, on one private address of this machine, remembered in `deploy/.env` until `--no-lan`).
  - `docker compose config` on the merged files (no daemon): proxy on 127.0.0.1 and the LAN address for 8080 and 8443; console on 127.0.0.1 only; missing address refused with a clear message.
  - Installer in a scratch copy with stand-in `docker` and `ip` (test doubles; the stand-in `up` renders the real merged configuration): `--lan <address>`, re-run keeps it, `--no-lan` clears it and keeps other `deploy/.env` lines, `RUSTGATE_LAN_IP` from the environment, `--lan auto` (ignores Docker bridges; refuses with several or no private addresses), `--demo --lan`. Refused without changing anything: a public address, an octet over 255, an address this machine doesn't have, shell metacharacters, a missing value. Found and fixed during the test: the tunnel line in the final message failed to expand (an apostrophe inside `${...}`), which made the installer exit with 1 after a successful start.
  - **Not run against real Docker or a real LAN.**

## Blocked or not run, and how to finish

| Item | Why it was not run | Command to run it |
|---|---|---|
| Live Swarm (SW-01/03/04 against real Docker) | No disposable lab cluster; the developer's Docker must not be touched | `RUSTGATE_TEST_SWARM_HOST=tcp://<lab>:2375 RUSTGATE_TEST_SWARM_CONFIRM=disposable make test-swarm` |
| LAN access (`./install.sh --lan`) from a second computer | No real network or Docker here | On the RustGate machine `./install.sh --lan auto`; from another computer on the LAN, `curl -H 'Host: <site>' http://<address>:8080/` and the SSH tunnel to the console |
| Docker image build, Compose run and `./install.sh` end to end | Docker deliberately not contacted | `./install.sh` (or `./install.sh --demo`) on a machine with Docker, then sign in with `deploy/secrets/admin-password` |
| Full-size section 7 gates | Takes about 12 minutes; the scaled versions pass | `make qg-full` |
| Proxy performance gate | Needs a dedicated 4 vCPU / 8 GiB host | See `docs/pilot-report.md` |
| Real-browser ML-KEM interop on the public listener | Only rustls clients with explicit groups were used | Open `https://<host>:8443` in current Chrome or Firefox and check `tls_group` in the proxy access log |
| PostgreSQL over TLS with ML-KEM | The local database has no TLS | Point `RUSTGATE_DATABASE_URL` with `sslmode=require` at PostgreSQL built with OpenSSL 3.5+ |
| Automatic HTTPS against Let's Encrypt | Needs a public domain and port 80; tests must not contact a real CA | Set `RUSTGATE_ACME_DIRECTORY=letsencrypt-staging`, open port 80 to the proxy, accept the terms in Settings, then Websites → Automatic → Get certificate now |
| Live Falco and Docker events | No Falco daemon here | `rustgate-collector run --input /var/log/falco/events.json` on a lab node |

## Next tasks

1. Run `docs/lab-testing.md`: stage 1 in GitHub Codespaces (install, images, Compose, single-node Swarm), stage 2 in a disposable cloud lab (Let's Encrypt, 3-manager Swarm with a real agent, browsers, performance, Falco). Record the results table here and in the matrix. The devcontainer and `deploy/compose.lab.yaml` were validated offline only (JSON, script syntax, merged `docker compose config` with no daemon); none of the lab steps have been run yet.
2. Close the console gaps: Overview filters and totals, the topology side panel, loading and retry states, an accessibility pass.
3. Run the performance gate on the pilot host.
4. Remaining first-run UX findings in `docs/ux/first-run/` (M2–M6, L1–L4; H1–H3 and M1 are done): an empty-pool hint on Routes, a publish step bar and post-publish test hint, clearer probe outcome, labelled grant controls, grouped import warnings. From `docs/user-journey.md`: a hint naming the bootstrap CLI, an approval countdown, copy buttons for one-time secrets.
5. Post-quantum follow-ups: client-certificate authentication on the admin link (it still uses a bearer token), ML-DSA certificates once clients support them, and a console indicator for the share of public connections that negotiated `X25519MLKEM768`.
6. Websites follow-ups: Thai for the remaining screens, Go live limited to one website's drafts (today it publishes all drafts, and says so), DNS-01 for wildcard certificates, and a usability test with a real customer.
7. nginx import follow-ups: follow `include` when several files are uploaded together, per-row host override for catch-all servers, and an option to keep nginx `backup` servers once RustGate supports standby targets.
