# Decisions and assumptions

1. **Dependency versions.** Pinned to well-established majors whose APIs were verified by compiling: axum 0.8, sqlx 0.8 (runtime queries, no compile-time DB), utoipa 5, rcgen 0.13, rustls 0.23, reqwest 0.12, pingora 0.9 with the `openssl` feature (system libssl). Newer majors existed (sqlx 0.9, utoipa 6, rand 0.10) but were not needed.
2. **Proxy admin channel.** Controller pushes snapshots to the proxy's private admin listener with a bearer token (>= 32 chars) read from a file. The listener must only bind on the private admin network. Agent and collector channels use mutual TLS as required; the proxy channel uses a token because the proxy is co-deployed on the private network and holds no administrator credentials.
3. **Snapshot digest.** `GatewaySnapshot::digest()` covers the revision number so each revision is distinguishable; `content_digest()` excludes it and is used to show that a rollback restores identical content.
4. **Loopback upstreams.** Loopback destinations are blocked unless the gateway's approved network list explicitly contains them. Only the demo/test profile approves 127.0.0.0/8. Metadata and link-local addresses are always blocked, even if approved.
5. **Health start state.** New targets start healthy and are removed after 3 consecutive failed probes (PRD PX-02 wording). Probes treat 2xx/3xx as success and never follow redirects.
6. **Retries.** The proxy never retries automatically (connection failures return 502); this trivially satisfies "never replay a non-idempotent request".
7. **Encoded paths.** Encoded `/`, `\`, `.`, `%`, control bytes, `.`/`..` segments and empty interior segments (`//`) are rejected with 400 before matching.

## D-008 rustls crypto provider for the agent channel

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
- An HTTP server that only redirects to HTTPS folds into Force HTTPS. Apply sets it only when a certificate is attached, so clients aren't sent to a host that can't serve TLS yet.
- `proxy_read_timeout` becomes the response-header timeout (and the WebSocket idle timeout), which is approximate: nginx measures time between reads.
