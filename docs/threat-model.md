# Threat model

Scope: the P0 pilot of RustGate. One controller, one gateway proxy, one Swarm cluster with a manager-side agent, and Falco collectors. Method: assets, trust boundaries, then threats grouped by STRIDE, each with its mitigation and the test that checks it.

## Assets

| Asset | Why it matters |
|---|---|
| Swarm manager API access (held by the agent) | Equivalent to root on the cluster |
| Route configuration and the active proxy snapshot | Controls where public traffic goes |
| TLS private keys, webhook signing secrets, internal CA key | Allow impersonating services or the controller |
| Master key file | Decrypts all of the above |
| Accounts, sessions and role grants | Gate every mutation |
| Audit log and incident history | Evidence; must not be altered |
| Telemetry and evidence | May contain secrets from logs; drive alerts |

## Trust boundaries

1. Browser ↔ console API: session cookie plus CSRF token, over HTTPS outside loopback.
2. Controller ↔ proxy admin API: TLS 1.3 with X25519MLKEM768 only, trusted through a dedicated admin CA, plus a bearer token, on a private network (D-020).
3. Controller ↔ agent and collector: mutual TLS 1.3 with X25519MLKEM768 only and an internal CA. The certificate CN is `{kind}:{id}`, and every request is checked against the database.
4. Agent ↔ Swarm manager API: an explicit endpoint only. No generic Docker API forwarding.
5. Proxy ↔ upstreams: only addresses inside approved networks.
6. Untrusted data entering the system: log lines, Falco output, service labels, imported names, forwarded headers, webhook responses.

## Threats and mitigations

| # | Threat (STRIDE) | Mitigation | Verified by |
|---|---|---|---|
| T1 | **S**: password guessing on the console | Argon2id hashes. Throttling at 5 failures per user or 20 per source in 15 minutes (429). AUTH-01 alert at 10 failures in 5 minutes | `ac03_sessions_throttling_csrf_and_auth01`, `argon2id_roundtrip` |
| T2 | **S**: session theft or CSRF | HttpOnly, SameSite=Strict, Secure cookies (configurable only for local HTTP). Double-submit CSRF on every mutation. 30 min idle and 12 h absolute expiry. Logout and disabling a user revoke the session server-side | `ac03_…`, e2e `AC-02` |
| T3 | **E**: a lower role mutates routes or Swarm | Deny-by-default RBAC evaluated server-side for each resource scope. The UI hides controls only as a hint. Denials are audited | `ac01_roles_enforced_server_side_and_denials_audited`, domain `deny_by_default`, `scoped_grants_do_not_leak` |
| T4 | **E**: one person pushes a risky production change | Production changes need an independent eligible approver. Approval is bound to the change digest (operation, resource, payload, base version) and expires after 15 min. Self-approval is refused and drift invalidates the approval | `ap01_two_person_approval_digest_drift_and_expiry`, e2e `AP-01` |
| T5 | **T**: replayed or duplicated execution | `Idempotency-Key` is required. A reused key with a different request returns 409. Jobs are queued once per change | `px06_execute_is_idempotent` |
| T6 | **T**: a malformed or hostile snapshot breaks the data plane | The proxy validates the whole snapshot before an atomic swap. A rejected snapshot keeps the active revision. The snapshot on disk is digest-verified on restart | `px06_rejected_snapshot_keeps_active_revision`, `restart_loads_verified_snapshot_and_refuses_corrupt_one` |
| T7 | **I/T**: SSRF through upstream targets (metadata service, management network) | Targets must resolve inside approved CIDRs. Link-local and metadata addresses are blocked even when approved. Loopback and management networks are blocked unless explicitly approved | `px02_blocks_metadata_even_when_approved`, `px02_loopback_and_management_blocked`, `m1_route_publish_reject…` |
| T8 | **S**: a client forges X-Forwarded-For to bypass CIDR rules or rate limits | The forwarded chain is walked right-to-left only through configured trusted proxies | `px04_cidr_rate_limit_and_forged_forwarding`, `px04_forged_header_from_untrusted_client_is_ignored` |
| T9 | **D**: request floods or large bodies | Per-client token-bucket rate limits (429), a maximum body size (413), timeouts (504), no automatic retries | `px04_…`, `px02_request_body_limit`, `px02_502_on_connection_failure_504_on_timeout_no_replay` |
| T10 | **S/E**: a rogue agent or collector | Single-use, expiring enrollment tokens. The CSR is signed by the internal CA. The CA is distributed with the token (no trust on first use). Identity is checked per request, so revocation is immediate. Simulated inputs are rejected outside demo | `sw_enroll_inventory_scale_drain_rollout_rollback_demo`, `sw01_pilot_refuses_simulated_inputs`, e2e `SW-01` (token reuse fails) |
| T11 | **E**: the agent is used as a general Docker remote | The agent accepts only typed commands (scale, availability, image update, rollback) with an expected version. There is no shell, exec or API passthrough. Writes are refused when inventory is stale or quorum is at risk, and manager drain is refused | `fixture_is_always_simulated_and_versions_guard_writes`, `sw04_rejects_manager_and_stale`, `sw05_unknown_state_blocks_mutation` |
| T12 | **I**: secrets leak through logs, events, notes or diffs | Redaction of tokens, keys, cookies, query values and env secrets before persistence, in events, notes and revision diffs. TLS keys are never returned. Signing secrets are shown once | `redacts_*`, `normalizes_shell_alert_and_redacts`, `soc01_demo_scenario_is_labelled_and_redacted`, e2e `SOC-01` |
| T13 | **T/R**: evidence or audit tampering | DB triggers make `audit_log` and `incident_history` append-only. Event de-duplication is keyed on (source, event_id) | `soc04_incident_lifecycle_and_append_only_history`, `qg_alerting_latency_and_replay_dedupe` |
| T14 | **I**: cross-scope data leakage in event search | Every query is filtered by cluster scope, and forced-cluster sources cannot attribute events to other clusters' services | `soc_falco_to_alert_dedupe…`, domain `scoped_grants_do_not_leak` |
| T15 | **S**: webhook spoofing or exfiltration | HTTPS only, host allowlist, HMAC-SHA256 signature header, bounded retries with backoff | `soc05_allowlist_https_only`, `soc05_signature_and_backoff`, `soc_falco_to_alert_dedupe_redaction_and_signed_webhook` |
| T16 | **T**: XSS from untrusted labels, log lines or YAML | The console never uses `v-html` (an eslint error). All values render as text. A strict CSP and `X-Frame-Options: DENY` are set on every response | `DiffList` "escapes untrusted labels", eslint `vue/no-v-html` |
| T17 | **D**: telemetry flood or collector outage | A bounded disk spool drops the oldest data and counts the drops. TEL-01 coverage gap. Batch size is capped | `soc02_spool_is_bounded_and_counts_drops`, `tel01_missing_heartbeat_opens_coverage_gap` |
| T18 | **I**: simulated data mistaken for real | Fixtures exist only in the demo profile, are labelled `simulated` end to end, and a demo banner is shown. The pilot profile rejects simulated inputs | `sw01_pilot_refuses_simulated_inputs`, unit test "pass the simulated flag to every SimBadge", e2e `SW-01` |
| T19 | **I**: the proxy admin API is exposed | It binds only on the private admin network (never published in Compose), requires a token of at least 32 characters, and the token file is read at start. It is served over PQ-only TLS, and the controller refuses plain HTTP to a non-loopback proxy | `admin_api_requires_token`, `pq03_admin_listener_is_pq_only_tls`, `pq03_admin_link_requires_tls_off_loopback` |
| T22 | **I**: harvest now, decrypt later. Traffic recorded today is decrypted once a quantum computer can break X25519/ECDH | Hybrid X25519MLKEM768 key exchange on every link (D-020). PQ-only on internal links (agent, collector, admin API). PQ-preferred with logged fallback on public HTTPS and upstreams, and `--tls-kx pq-only` when every client supports it | `pq01_*` (pqtls), `pq01_agent_listener_requires_ml_kem_768`, `pq02_*`, `pq03_*`, `soc_falco_…_signed_webhook` (PQ-only receiver) |
| T21 | **T/I/D**: an uploaded nginx file is hostile: oversized, deeply nested, contains secrets or markup, or tries to make the controller read files or resolve hosts | Parsed in memory with byte, token and depth limits; never stored (only its SHA-256 is audited); `include` is not followed and nothing is resolved; header and secret values are redacted before they leave the controller; the console renders all of it as text; apply re-parses server-side, requires the reviewed digest and creates drafts only, which still need revision, approval and publish. A location nginx protects with authentication (`auth_basic`, `auth_request`, `auth_jwt`, `ssl_verify_client`) is blocked, so it can't become an open route | `enforces_limits_on_untrusted_input`, `im01_secrets_in_imported_config_are_redacted`, `im01_authenticated_locations_are_blocked`, `im01_nginx_import_creates_drafts_that_publish_and_serve`, unit `ImportView` (script text stays text) |
| T23 | **S/T/I**: automatic HTTPS is abused: a stranger gets a certificate for our domain through the proxy, the challenge endpoint serves attacker text, a hostile or broken CA returns markup or floods the logs, or tests hit the real CA | ACME is off until `RUSTGATE_ACME_DIRECTORY` is set and an administrator accepts the terms (audited). Only the controller can stage answers, over the authenticated admin API. The proxy accepts only base64url tokens whose answer is `token.<thumbprint>`, keeps them in memory for at most one hour, caps them at 1000, and serves only exact tokens. Orders need `manage_certificates`, contain only DNS names (no wildcard, IP or single label, at most 10) and run one at a time per gateway and name set. CA text is stripped of control characters and truncated. Issued certificates pass the same validation as uploads, and renewals go live only with a publish (with approval on production). Tests use local Pebble only | `ws02_acme_answers_*` (proxy), `ws02_*` (controller unit), `ws02_automatic_https_issues_serves_and_renews_with_pebble` |
| T24 | **E/T**: the simplified Websites screens become a way around change control or the network allowlist | `/api/v1/sites` writes drafts with the same permissions as routes (`save_route_draft`; viewers 403, denials audited). Saves are checked server-side (approved networks, forbidden addresses, certificate covers the host) and are atomic with a digest guard. Go live uses the normal revision → change → approval → execute path; on production it stops at the proposal. The wizard offers network approval only to administrators and only for approvable addresses | `ws01_site_wizard_saves_drafts_that_go_live_and_edit_safely`, `ws01_*` (unit), e2e `WEB-01`, `WEB-02`, unit `WS-03 go live` |
| T20 | **E**: the developer's real Swarm is touched by tests | No automatic Docker connection. The live test needs an explicit endpoint, `CONFIRM=disposable` and a `rustgate.test=disposable` manager label | `docker_adapter_requires_explicit_endpoint_scheme`, `scripts/test-swarm.sh` |

## Residual risks and assumptions

- **The proxy admin channel authenticates the controller with a bearer token, not a client certificate.** The channel is encrypted (D-020), but an attacker on the management network who holds the token can push snapshots. The snapshots are still validated.
- **The master key is a file on disk.** There is no HSM or KMS integration in P0. Anyone who obtains the host can read it and decrypt secrets.
- **The agent necessarily holds manager-API power.** A compromised agent host is a compromised cluster. RustGate limits what the controller can ask of the agent; it cannot limit the host itself.
- **The console has no built-in TLS.** A TLS-terminating proxy is required beyond loopback, and `RUSTGATE_COOKIE_SECURE=true` must be set.
- **Single controller instance.** There is no HA, and jobs are executed by the one worker.
- **Post-quantum protection covers key exchange only** (D-020).
- **HTTP-01 proves control of port 80, not of the domain's DNS.** Anyone who can route a domain's traffic to this proxy can obtain a certificate for it through RustGate, but only by asking for it as a user with `manage_certificates`. Use CAA records to restrict which CA may issue for your domains.
- **Go live publishes every draft on the gateway**, not only the website being edited (D-022). The revision diff on the change page lists everything that will change.
  - Certificates are still ECDSA, so authentication relies on classical signatures.
  - Public clients without ML-KEM fall back to X25519 unless the listener runs `pq-only`.
  - PostgreSQL TLS depends on the database server's OpenSSL.
- **Moderate npm audit findings remain** in development-only dependencies (glob/minimatch via `@vue/test-utils` → js-beautify). They are not shipped in the console bundle.
