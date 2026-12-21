# Decisions and assumptions

1. **Dependency versions.** Pinned to well-established majors whose APIs were verified by compiling: axum 0.8, sqlx 0.8 (runtime queries, no compile-time DB), utoipa 5, rcgen 0.13, rustls 0.23, reqwest 0.12, pingora 0.9 with the `openssl` feature (OpenSSL 3.6.3 vendored through `openssl-src`; see D-020). Newer majors existed (sqlx 0.9, utoipa 6, rand 0.10) but were not needed.
2. **Proxy admin channel.** Controller pushes snapshots to the proxy's private admin listener with a bearer token (>= 32 chars) read from a file. The listener must only bind on the private admin network. Agent and collector channels use mutual TLS as required; the proxy channel uses a token because the proxy is co-deployed on the private network and holds no administrator credentials. D-020 adds TLS 1.3 with X25519MLKEM768 only to this channel; the token is still required.
3. **Snapshot digest.** `GatewaySnapshot::digest()` covers the revision number so each revision is distinguishable; `content_digest()` excludes it and is used to show that a rollback restores identical content.
4. **Loopback upstreams.** Loopback destinations are blocked unless the gateway's approved network list explicitly contains them. Only the demo/test profile approves 127.0.0.0/8. Metadata and link-local addresses are always blocked, even if approved.
5. **Health start state.** New targets start healthy and are removed after 3 consecutive failed probes (PRD PX-02 wording). Probes treat 2xx/3xx as success and never follow redirects.
6. **Retries.** The proxy never retries automatically (connection failures return 502); this trivially satisfies "never replay a non-idempotent request".
7. **Encoded paths.** Encoded `/`, `\`, `.`, `%`, control bytes, `.`/`..` segments and empty interior segments (`//`) are rejected with 400 before matching.

## D-008 rustls crypto provider for the agent channel (superseded by D-020)

Replaced: rustls now uses aws-lc-rs with ML-KEM-768. The original note follows.

rustls 0.23.48 deprecated `crypto::ring::default_provider()` because ring has no
post-quantum key exchange. The agent mTLS listener and clients use ring explicitly
(`#[allow(deprecated)]` at one call site each) to avoid the aws-lc-rs C/cmake toolchain
in the build image. The channel is private (controller ↔ enrolled agents), uses TLS 1.2+
with certificate pinning to the internal CA. Revisit by enabling `aws-lc-rs` when the
build image carries cmake and a C compiler.

## D-009 Bollard 0.19 for the real Swarm adapter

Bollard 0.18 lacks the node, task and swarm endpoints the agent needs, so 0.19 is used, with its `query_parameters` builders. `BollardDate` is a string without the `time` feature and is parsed as RFC 3339. The Docker `Service` model does not carry `PreviousSpec` in a form the agent uses, so the controller derives `previous_image` from the inventory history (`COALESCE`/`CASE` in `services/inventory.rs`).

## D-010 Enrollment CA distribution

The enrollment-token response includes the controller CA (`ca_pem`), shown once with the token. The agent pins that CA for enrollment, so there is no trust on first use. The client verifier also allows unauthenticated TLS for `/agent/v1/enroll` only. Every other agent endpoint requires a client certificate, which is checked against the database (fingerprint, `revoked_at IS NULL`) on each request, so revocation is immediate.

## D-011 Clippy type-complexity threshold

`clippy.toml` sets `type-complexity-threshold = 800`, so sqlx row tuples (`query_as` into tuples) don't need ad-hoc structs. All other lints run at default levels with `-D warnings`.

## D-012 Gateway environment and activation

A gateway is created in `development`, where publishing needs no independent approval. Moving it to `production` is an `activate` change that a second administrator must approve. The environment is deliberately not a start-up setting, because one would silently override that approved change.

## D-013 Health and bootstrap subcommands

Runtime images are slim and have no curl or python. `rustgate-controller healthcheck` and `rustgate-proxy healthcheck` probe `/readyz` and `/healthz` with a plain HTTP/1.0 GET. First-admin bootstrap stays loopback-only. For container deployments, `rustgate-controller bootstrap-admin` calls the same endpoint from inside the controller's network namespace (`docker compose exec`), so the endpoint isn't opened to remote callers.

## D-014 Demo scenario endpoint

`POST /api/v1/demo/events` exists only in the demo profile and requires `manage_system`. With an empty body it ingests a built-in scenario: one RUN-01 shell event and 12 AUTH-01 login failures from 198.51.100.23, a documentation address. Every event is labelled simulated. Real ingestion endpoints keep rejecting simulated input.

## D-015 Local stack without Docker

`scripts/local-stack.sh` runs the whole stack from built binaries, with fixture backends served by `python3 -m http.server`. `make dev`, `make demo` and the Playwright suite use it, on separate state directories, databases and ports. This keeps "no automatic Docker connection" true for every default developer workflow. Compose is used only through the explicit `compose-*` targets.

## D-016 Quality-gate scaling

Section 7 targets are proposals to be measured. Tests run scaled sizes in `make test`, so CI stays fast, and the PRD sizes run with `RUSTGATE_QG_FULL=1` (`make qg-full`). Alert latency is measured from event receipt to evidence persistence. Rule evaluation is synchronous with ingest, and webhook delivery is excluded.

## D-017 Frontend toolchain

TypeScript 5.9 rather than 7, because typescript-eslint requires TypeScript < 6.1. `@playwright/test` 1.63 matches the Chromium preinstalled in the build environment. npm audit reports moderate findings in development-only transitive dependencies (glob/minimatch via `@vue/test-utils` → js-beautify). They are not shipped in the bundle and have been left as they are.

## D-018 nginx import (addition beyond P0)

Requested after the P0 milestones. The parser is a separate pure crate (`crates/nginx-import`), with no I/O: it never reads `include`d files or certificate files, and never resolves names, because the input is untrusted text. Analysis and apply are separate calls. Apply re-parses the text server-side and requires the digest the user reviewed, so a client can't submit an altered plan. It creates drafts only, in one transaction, so publishing keeps every existing guard: validation, approved networks, approval and the audited job.

Mapping choices:
- One route per `server_name` × `location`. RustGate routes need an exact host, so regex and wildcard names are reported, not guessed.
- Pools are deduplicated by targets plus pool-level settings. Timeouts and body size live on the pool in RustGate, so locations with different values get pool variants (`name-2`).
- nginx `allow`/`deny` is first-match, and RustGate policies are deny-wins. Overlaps where nginx would allow first are flagged as *Behaves differently*.
- `limit_req` rates in r/m round up to r/s. A missing burst becomes the rate.
- **Authentication blocks the row.** RustGate can't enforce nginx authentication: `auth_basic`, `auth_request`, `auth_jwt` and `ssl_verify_client` (`on`, `optional` or `optional_no_ca`). A route made without it would serve the location to anyone. So a mapping where any of these is in effect cannot be imported. The rule follows nginx inheritance from `http` and `server`, and `off` lifts it. Protect the upstream itself, then remove the directive and import again. Added after the security review; previously these rows were only flagged.
- An HTTP server that only redirects to HTTPS folds into Force HTTPS. Apply sets it only when a certificate is attached, so clients aren't sent to a host that can't serve TLS yet.
- `proxy_read_timeout` becomes the response-header timeout (and the WebSocket idle timeout), which is approximate: nginx measures time between reads.

## D-019 First-run guidance (addition beyond P0)

From the usability review in `docs/ux/first-run/` (H1–H3, M1).
- **Network warnings come from the server.** Pool responses carry `network_warnings`, computed with the same `check_destination` rule the proxy enforces, so the console never re-implements policy. Only IP-literal targets are checked. Names would need DNS on every list call; they are still checked by the probe and by the proxy at connect time.
- **Pre-filled, never auto-saved.** The approve link suggests the single address (`/32` or `/128`), the narrowest grant that fixes the warning, not a wider range. Settings accepts only plain CIDRs from the query string, adds them to the form, and changes nothing until an administrator saves. Destinations that are never allowed get no approve link.
- **Checklist from real state only.** Overview ticks each step from the overview, pools and gateway data. It hides when the first route has traffic, when the gateway has published more than once (traffic is only counted over 15 minutes), or when the user hides it (per browser). People who cannot save route drafts don't see it.
- **Unpublished is not failing.** Before the first publish the proxy reports `not_ready` because it has no snapshot. Overview labels that *waiting for first publish* and draws the gateway node as unknown.
- **Narrow screens.** Below 760 px the sidebar becomes a menu and tables scroll sideways rather than being clipped.

## D-020 Post-quantum key exchange: X25519MLKEM768 (addition beyond P0; supersedes D-008)

Requested after M5. Every TLS connection RustGate makes or accepts uses the hybrid group `X25519MLKEM768` (ML-KEM-768 combined with X25519, IANA 0x11EC). Recorded traffic stays confidential unless *both* ML-KEM-768 and X25519 are broken, which addresses "harvest now, decrypt later". It is the group browsers and OpenSSL 3.5+ already prefer.

- **Two policies** (`crates/pqtls`):
  - *pq-only*: TLS 1.3 with `X25519MLKEM768` only, where RustGate controls both ends: agent and collector mTLS, and the controller → proxy admin API. A peer without ML-KEM is refused, never silently downgraded.
  - *pq-preferred*: `X25519MLKEM768` first, then X25519, P-256 and P-384 (TLS 1.2 still allowed), where the peer is outside RustGate's control: public HTTPS, proxy → upstream, proxy health checks, the pool probe and webhooks.
- **Libraries.** rustls uses aws-lc-rs (ring has no ML-KEM). Every binary calls `rustgate_pqtls::install_default()` first, which makes pq-preferred the process default, so reqwest and sqlx clients inherit it. The proxy's Pingora uses OpenSSL 3.6.3, vendored at build time, which has ML-KEM natively. The listener sets its groups with `set_groups_list`, and upstream connections set them through `PeerOptions.curves`. The build image and CI already install cmake and clang, which was the condition D-008 named.
- **Public HTTPS** is pq-preferred by default. `--tls-kx pq-only` (`RUSTGATE_PROXY_TLS_KX`) refuses clients without ML-KEM, and so also refuses TLS 1.2. The access log's `tls_group` field records the negotiated group per request, in OpenSSL's spelling (`X25519MLKEM768`, `x25519`, `secp256r1`), so operators can measure fallback before switching.
- **Admin link.** It was plain HTTP with a bearer token (item 2). With `--admin-tls-cert`/`--admin-tls-key`, the proxy serves the admin API over pq-only TLS. The controller needs `RUSTGATE_PROXY_ADMIN_CA_FILE` for an `https://` admin URL, and refuses to start with plain `http://` to a non-loopback host unless `RUSTGATE_ALLOW_PLAINTEXT_PROXY_ADMIN=true`. Loopback stays allowed for single-host development. `scripts/gen-admin-tls.sh` creates a one-off CA, signs the listener certificate and discards the CA key, so nothing else can be signed by it. The container healthcheck probes over TLS, pinned to the listener's own certificate.
- **Not changed.** Certificates and signatures stay ECDSA/RSA: browsers and public CAs don't support ML-DSA certificates yet, and a quantum attacker can only forge authentication at handshake time, not retroactively. At-rest encryption is already AES-256-GCM with a 256-bit key. PostgreSQL TLS (sqlx) inherits pq-preferred, but whether ML-KEM is used depends on the server (OpenSSL 3.5+). This is not verified here, because the local database runs without TLS.
- **Upgrade order.** Agents and collectors built before this change offer no ML-KEM, so the PQ-only agent listener refuses them. Upgrade them together with the controller.

## D-021 One-command install (addition beyond P0)

`./install.sh` wraps the documented Compose path so that a first install is a single command and needs only Docker, Compose v2 and openssl.
- **Docker use is explicit and visible.** It runs only when the user runs it. It prints the Docker context it will use, and it fails with a clear message when Docker is missing or not running.
- **No Swarm.** It never initializes or changes a Swarm, and nothing in the stack mounts the Docker socket.
- **First administrator.** The bootstrap endpoint stays loopback-only. The installer calls `rustgate-controller bootstrap-admin` inside the controller container, as the manual steps do. The password is random (32 characters), written 0600 to `deploy/secrets/admin-password` and never printed. If users already exist, it reports that and changes nothing.
- **Idempotent.** Secrets are kept, the stack is rebuilt in place, and the administrator is not recreated. A remote `curl | sh` installer would need published images and a public repository; neither exists yet, so it is not provided.


## D-022 Websites: a guided view over routes (addition beyond P0)

Requested for customers who know "this path goes to that server" but not proxies, pools or revisions. A **website** is every non-archived route for one host on one gateway. It is a view, not a new kind of configuration: `/api/v1/sites` reads and writes the same route and pool drafts as the Routes and Upstreams pages, so revision, approval, publish, rollback and audit work exactly as before.
- **Screens.** *Websites* lists each site as a flow map (Visitors → domain and padlock → paths → servers) with Live / Changed / Draft status. *Add a website* is a 4-step wizard (address, HTTPS, where requests go, review) with the map drawn live beside the form. *Edit on map* is a drag-and-drop editor: drag "new path" onto the domain and "new server" onto a path, drag a server to another path to move it, click a box to edit it in the side panel. Swarm and shared pools are shown but are not edited from here.
- **Servers are typed as URLs or `host:port`.** The controller makes one pool per path, named `site-<host>[-n]`, reuses it while the path keeps it, and archives `site-` pools nobody uses anymore. Pools with other names are never archived from here.
- **Checks come from the controller.** `POST /sites/check` returns issue codes with a field path and parameters (`server_needs_approval`, `certificate_wrong_host`, `prefix_duplicate`, ...). The console translates the codes, so the same check works in Thai and English. `PUT /sites` refuses a save that has errors (422 `site_invalid`) and is atomic: all paths of the site change together, or none.
- **Concurrency.** Each site has a digest of its routes' ids and versions. An edit must send the digest it started from; if someone changed the site meanwhile, it gets 409 `site_changed` and the editor offers to reload. Prefixes can be swapped in one save: a route moves through a temporary prefix inside the transaction.
- **One Go live button.** It creates a revision, proposes a publish and, when no approval is needed (development gateway), executes it and waits for the job. On a production gateway it stops after the proposal and links to the change for an independent approver: the button never weakens D-005/AP-01. A developer can save drafts but Go live tells them to ask an operator, because the server returns 403. Go live publishes *all* drafts on the gateway, the same as Propose publish, and says so.
- **Approving a network from the wizard** is only offered to administrators and only for addresses the server marks approvable (`/32` of a loopback or private address), using the gateway's `If-Match` update. Forbidden addresses (metadata, link-local) have no button.
- **Thai and English** are switchable on the new screens only (`frontend/src/i18n.ts`, choice kept per browser, default from the browser language). A unit test keeps both dictionaries' keys identical. Other screens stay English.

## D-023 Automatic HTTPS with ACME, HTTP-01 answered by the proxy (addition beyond P0; PX-03 P1 item)

- **Off unless configured.** `RUSTGATE_ACME_DIRECTORY` is unset by default; set it to `letsencrypt-staging`, `letsencrypt` or an `https://` directory (`RUSTGATE_ACME_CA_FILE` adds a private root). Nothing contacts a CA until then. An administrator must also enter a contact e-mail and accept the CA's terms in **Settings → Automatic HTTPS**. Who accepted and when is stored and audited (`acme.terms`). The account key is kept encrypted in the secrets table. If the directory changes, the terms must be accepted again.
- **HTTP-01 on the proxy, not the controller.** The controller stages `token → key authorization` on the proxy over the authenticated admin API (`PUT /v1/acme-challenges/{token}`). The proxy answers `/.well-known/acme-challenge/{token}` from memory before routing, redirects and the not-ready check, so a site with "HTTPS only" or no published routes can still be validated. Tokens must be base64url, the answer must be `token.thumbprint`, entries expire after one hour at most, and the store is capped at 1000. Unknown tokens fall through to normal routing. Challenges are deleted after the order.
- **Issuance stores a normal certificate version.** The result goes through the same validation and storage as an upload (`source = acme`) and is audited as `certificates.issue`. Only DNS names are ordered: no wildcards (they would need DNS-01), no IP addresses, no single-label names, at most 10. One order per gateway and set of names runs at a time.
- **Renewal follows rotation.** A worker renews 30 days before expiry (6 h backoff after a failure). The new version becomes live with the next publish, exactly like a manual rotation, so a renewal is never a silent production change. The site shows *Changed* and a `certificate.renewed` event is raised. Expiry alerts now also look at versions referenced by the active snapshot, so an unpublished renewal still warns.
- **Errors are short and coded** (`acme_rate_limited`, `acme_unreachable`, `acme_name_rejected`, `acme_gateway_unavailable`, `acme_failed`). CA text is treated as untrusted: control characters are removed and it is truncated before it is stored or shown.
- **Testing.** `apps/controller/tests/m8_acme.rs` runs against a local Pebble and challtestsrv (`scripts/pebble-local.sh` builds them into `target/pebble`). It skips when Pebble is absent, and `RUSTGATE_REQUIRE_PEBBLE=1` makes absence a failure. Real Let's Encrypt is never contacted by tests.

## D-024 Real-world lab: Codespaces and a disposable cloud lab

Requested so the items CI can't cover can be tested for real. `docs/lab-testing.md` is the runbook.
- **Codespaces** (`.devcontainer/`): Ubuntu 24.04 like CI, Rust from `rust-toolchain.toml`, Node 22, PostgreSQL 16, Chromium, and Docker-in-Docker. The Docker daemon is private to the codespace, so `./install.sh` and the single-node Swarm smoke test can't reach any other host. Builds use `CARGO_INCREMENTAL=0` and no debug info: a fresh `cargo build --workspace --all-targets` then takes 2.2 GB (measured), so 4 cores and 32 GB disk are enough.
- **Cloud lab overlay** (`deploy/compose.lab.yaml`) is separate from the normal Compose file, so the default stays loopback-only. It publishes the proxy on 80/443 for Let's Encrypt and browsers, and the agent listener only on a private address that must be set explicitly (`RUSTGATE_LAB_PRIVATE_IP`, no default), with that address added to the agent certificate. The console stays on loopback behind an SSH tunnel.
- **Docker API is never exposed.** The live Swarm test reaches the lab manager through an SSH tunnel to its socket; its existing guards (`CONFIRM=disposable`, the `rustgate.test=disposable` manager label, refusing the default local socket) are unchanged.
- **Not run.** The devcontainer and the runbook were validated offline only; results go into the runbook's table and `docs/STATUS.md` when someone runs them.

## D-025 Project landing page, license and donations

Requested: "landing page, study and copy strategy with open source and donate coffee". Choices made with the user: Buy Me a Coffee, GitHub Pages, English + Thai, Apache-2.0. Reasoning for the wording is in `docs/landing-strategy.md`.
- **License file.** `LICENSE` is the official Apache-2.0 text. `Cargo.toml` already declared Apache-2.0, but the repository had no license file.
- **Static, same-origin page.** `site/` is plain HTML, CSS and JS with no build step and no framework, so it can't drift from a build pipeline and needs no secrets. The CSP allows only same-origin scripts, styles and images. There are no analytics, cookies, web fonts or third-party scripts; the language choice is the only stored value. English is written once in `index.html`; `app.js` holds the Thai strings and sets text with `textContent` only.
- **Donation link only when configured.** The Buy Me a Coffee username is one setting in `site/app.js`. It must match `^[A-Za-z0-9_-]{1,64}$`; otherwise every coffee button stays hidden and has no `href`. The button is a plain link, not the provider's widget, so nothing is loaded from the provider until a visitor clicks. "Star on GitHub" is the primary call to action. Wording says donations do not buy support or features.
- **Honest status.** The page lists what is checked on every change and what is not proven yet (multi-node lab, independent audit, macOS). No test counts or performance figures, which would go stale silently.
- **Publishing needs the owner.** `.github/workflows/pages.yml` deploys `site/` on pushes to main that touch it, with `pages: write` and `id-token: write` only on the deploy job. It does nothing useful until the owner sets Pages to "GitHub Actions". `.github/FUNDING.yml` was added only once the username was known (`JKWEBNGINX`), because GitHub would otherwise show a broken Sponsor link.
- **Tested in CI.** `make site-check` runs the page in Chromium (desktop and phone, both languages) with a local static server and no network access beyond 127.0.0.1.

## D-026 Websites on a local network; console through an SSH tunnel

Requested after an install on Linux could not be reached from another PC. Everything was, and by default still is, published on `127.0.0.1` only.
- **Console stays on loopback.** It has no built-in TLS, and the default Compose settings don't mark the session cookie Secure, so publishing it on a network would send passwords and session cookies in clear text. The installer now prints an SSH tunnel command (`ssh -N -L 8088:127.0.0.1:8088 <user>@<address>`) and the README explains it. The user first chose "tunnel is enough", then asked for the LAN option for websites as well.
- **Proxy on one LAN address, opt-in.** `deploy/compose.lan.yaml` adds the proxy's HTTP and HTTPS ports on `RUSTGATE_LAN_IP` alongside the loopback ones; it publishes nothing else. Binding one address, not `0.0.0.0`, keeps the ports off other interfaces (VPNs, a second network card). Compose refuses the overlay when the variable is empty.
- **Installer guards.** `./install.sh --lan <address>|auto` accepts only a private IPv4 address (10/8, 172.16/12, 192.168/16) that belongs to this machine. Anything else is refused before any change, including public addresses (those belong to the lab overlay and its runbook) and malformed input. `auto` uses the machine's only private address, ignoring Docker and VM bridges, and refuses to guess when there are several. The choice is stored as `RUSTGATE_LAN_IP` in `deploy/.env`, so a later `./install.sh` keeps it; `--no-lan` removes it.
- **Limits stated where people look.** Docker-published ports bypass `ufw`; websites need name resolution to the LAN address; Let's Encrypt can't validate a LAN-only address.
- **Testing.** The merged Compose configuration was rendered with `docker compose config` (files only, no daemon): proxy on `127.0.0.1` and the LAN address for both ports, console on `127.0.0.1` only, and a clear error when the address is missing. The installer was run in a scratch copy against stand-in `docker` and `ip` commands (test doubles that record calls and serve fixed addresses; the stand-in `up` renders the real merged configuration). Not run against real Docker or a real network.

