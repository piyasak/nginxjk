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
