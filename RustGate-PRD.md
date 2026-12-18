# RustGate | Product requirements for Claude Code

Version 1.0 · 18 December 2026 · Proposed scope · English UI · Self-hosted Linux

## 1. Product decision

Build a Rust reverse proxy that an operator can configure from a browser. Connect one existing Docker Swarm, publish a selected service through HTTPS, and let an analyst investigate alerts against the same service. The first release succeeds when an operator can answer three questions from the same screen.

- Which service handled this request?
- What changed before the error rate rose?
- Can I restore the last working route without restarting unrelated applications?

**First demo.** On a private test network, publish grafana.example.test through a new route to the Grafana service on port 3000. Check the proposed route with the simulator. Deploy it, watch a real request reach the service, then update the service replica count. A simulated Falco event should open an alert linked to that service. Assign the incident, review the change timeline and restore the previous route revision. Keep simulated evidence clearly labelled.

**Release boundary.** P0 is the working pilot in sections 2–9. P1 and P2 are future work. Use a single controller, one proxy instance and one existing Linux Swarm for P0. Include cluster IDs from day one. No production SLA or high availability claim. No direct control of factory devices.

## 2. People and permissions

Enforce permissions on each API and resource. Hide unavailable UI actions. Roles are additive within assigned scope. Deny by default. Only administrators manage accounts, scope grants and upstream network allowlists.

| Role | Can do within scope | Cannot do by default |
|---|---|---|
| Viewer | View health, topology and aggregate metrics | Read raw events, change settings |
| Developer | View assigned services and save route drafts | Publish or scale production |
| Operator | Publish, roll back, scale replicated services, request worker drain | Approve own change or administer accounts |
| Analyst | Review redacted events, assign and resolve incidents | Modify workloads or routes |
| Administrator | Configure system, enroll agents, approve changes and perform operations | Bypass independent approval or read stored private keys through API |

Require two distinct users for production publishes, rollbacks, scaling and worker drain. Bind approval to actor, operation, resource, exact payload digest and base version. Expire after 15 minutes or on drift. Development publishes and scaling can run immediately after confirmation. Drain always requires approval. Record allowed and denied actions. Permit local bootstrap of the first administrator once, then disable bootstrap. Production activation requires two eligible accounts.

## 3. Screens and acceptance requirements

### Overview and service detail

| ID | Operator experience | Acceptance check |
|---|---|---|
| UI-01 | Overview shows requests/s, 5xx rate, p95 latency, healthy upstreams, desired/running tasks, manager quorum, open critical incidents and last event time. Filter by cluster and time. | Show sample counts, timestamp and stale state. Empty data displays Unknown, never a fabricated zero. |
| UI-02 | Follow domain → route → service → tasks → nodes. A side panel shows recent releases, health, redacted logs and alerts. | A fixture with two tasks behind a Swarm VIP shows both as candidates. Attribute a specific task only with trace or application evidence. |
| UI-03 | Navigation includes Overview, Routes, Upstreams, Certificates, Swarm, Security, Incidents, Changes and Settings. | Deep links survive refresh. Each view handles loading, empty, disconnected, denied and retry states. Keyboard controls and text accompany status colors. |

### Proxy and web configuration

| ID | Required behavior | Acceptance check |
|---|---|---|
| PX-01 | Create, edit, duplicate, disable and archive routes. Match exact lowercase host and longest segment-aware path prefix. Preserve method, query and path unless explicit prefix stripping is selected. | /api wins over / for /api/orders, never for /apiary. Reject duplicate normalized host/prefix pairs. Return 404 for an unknown host. |
| PX-02 | Select an approved static HTTP(S) pool or discovered Swarm service. Support round robin, active health probes, timeouts, bounded request size and WebSocket upgrades. | With two test backends, remove one after three failed probes and restore after two successes. Return 503 if all are unhealthy, 502 on connection failure and 504 on timeout. Never replay a non-idempotent request automatically. |
| PX-03 | Upload a PEM certificate and key through a restricted form. Show SANs, issuer, fingerprint and expiry. Support SNI, redirect to HTTPS, rotation and expiry alerts at 30, 14 and 7 days. | Reject expired, mismatched or wrong-host certificates. A new handshake sees the rotated certificate. Private keys never appear in exports, responses or logs. |
| PX-04 | Configure per-route source CIDR rules and a per-client request rate and burst. Trust forwarded client IP only from configured proxies. | Denied traffic returns 403. Rate overflow returns 429. A forged forwarding header from an untrusted client cannot change identity. |
| PX-05 | Simulate host, path, method and source against a draft. Explain selected policy, pool and rewritten target. A separate connectivity test runs only for allowed upstreams. | Simulation produces no network calls, quota changes or published revisions. Distinguish predicted routing from verified reachability. |
| PX-06 | Show a redacted diff, validate, approve when required, publish and roll back the entire route configuration as a versioned snapshot. | A bad update keeps the previous revision live. New requests see the new revision after acknowledgement. Existing streams finish. Rollback creates a new revision from old content. |

Default probe every 10 seconds with 2-second timeout. Default connection timeout 3 seconds, response header timeout 30 seconds, request body limit 10 MiB. Configure upgraded stream idle timeout separately. Reject ambiguous encoded separators, traversal segments and malformed hosts before matching. Validate upstream TLS names and trust chains. Permit private destinations only in approved networks. Check resolved addresses at connection time, pin the selected address and disallow probe redirects. Block metadata, loopback, link-local and management endpoints. Never infer a public route from discovery alone.

### Docker Swarm

| ID | Required behavior | Acceptance check |
|---|---|---|
| SW-01 | Enroll one manager-side agent with a single-use token and mutual TLS. List managers, leader, workers, availability, services, tasks, images, networks and published ports. | Reusing an enrollment token fails. Reconcile every 30 seconds. After 90 seconds without a successful sync mark stale, disable writes and retain last-known inventory. |
| SW-02 | Create a draft route from a selected service and port. Use a reachable service DNS name over a shared overlay or an explicitly approved published endpoint. | Selecting a service without a reachable network path blocks publish with a useful cause. Existing routes retain stable Swarm service IDs across display-name changes. |
| SW-03 | Scale replicated services from 1 to the configured maximum, initially 20. Show desired vs running counts and per-task failure reasons. | Reject global services, stale service versions and out-of-range values. Scaling 2 to 3 completes only once 3 tasks are running. Report partial convergence after 120 seconds. |
| SW-04 | Preview worker drain, list affected tasks, constraints and remaining capacity. Restore scheduling with Active. | Reject manager drain, unknown capacity, insufficient eligible capacity, stale data or missing approval. Warn that standalone containers are unaffected. Reactivation never promises immediate rebalance. |
| SW-05 | Calculate manager majority as floor(N/2)+1. Display reachable voters and quorum risk. | In a three-manager fixture, warn at two reachable and block changes at one. Unknown leadership or manager state blocks mutation. |
| SW-06 | Show a service update diff for a pinned image digest, perform rolling update one task at a time and offer rollback to the previous service spec. | Pause on failed rollout, show task errors and require the same change controls for rollback. Explain that service rollback does not restore application data. |

All mutations use the manager API through a narrowly scoped agent. Recheck live versions and permissions immediately before execution. Never attach the Docker socket to the console, database, public proxy or telemetry UI. No arbitrary shell, generic Docker API forwarding or pasted command execution. If the cluster becomes unreachable, show Unknown and reconcile before retrying an ambiguous operation.

### SOC and incidents

| ID | Required behavior | Acceptance check |
|---|---|---|
| SOC-01 | Ingest proxy summaries, audit records, Swarm manager events, per-node Docker events and Falco JSON through authenticated collectors. | Reject invalid envelopes. Duplicate source IDs count once. Record source, observed time, ingest time and coverage gaps. A node without a collector is visibly unmonitored. |
| SOC-02 | Search redacted events by UTC interval, source, severity, route, service, node and request ID. | Paginate by stable time and ID cursor. Cross-scope queries return no unauthorized rows or counts. |
| SOC-03 | Evaluate rules below. Group related evidence into an alert with first/last seen, count, severity and rule version. | Replaying a batch leaves counts unchanged. A new event in the grouping window increments an existing alert. |
| SOC-04 | Create an incident from one or more alerts. Assign owner, add notes, inspect linked evidence and record outcome. | Enforce transitions server-side. Require a resolution reason and store the immutable timeline. Reopening retains history. |
| SOC-05 | Notify through an allowlisted HTTPS webhook with signed payload and delivery status. | Retry failures with backoff up to five attempts, show exhausted deliveries and support manual retry with the same delivery ID. Never include secrets or raw request bodies. |
| SOC-06 | Display coverage, open alerts by severity, time to detection and time to resolution. | Report missing timestamps separately. Detection time is first alert minus earliest matched event. Resolution time is resolution minus incident creation. Exclude unresolved cases from resolution averages. |

**Initial rule catalog.** Thresholds are configurable pilot defaults. Evaluate in UTC event time with a 60-second allowance for late events. Keep older records searchable and flag late arrivals. Use cluster + rule + entity as the grouping key for 15 minutes from first detection. Preserve evidence when an analyst suppresses a notification.

| Rule | Condition and entity | Severity | Expected action |
|---|---|---|---|
| AUTH-01 | 10 failed management logins from one source in 5 minutes | High | Review account and source |
| CFG-01 | Active route digest differs from acknowledged revision outside a deployment | High | Compare snapshots |
| RUN-01 | Falco reports unexpected shell activity for a monitored container | High | Review task and deployment timeline |
| SWM-01 | New manager membership without approved external change reference | Critical | Verify identity with cluster owner |
| EXP-01 | Internal service gains an unapproved published port | Critical | Compare published ports with allowed baseline |
| TEL-01 | Collector heartbeat missing for 90 seconds | High | Flag coverage gap and notify owner |
| WEB-01 | At least 100 requests in 5 minutes with 5xx share at least 5% for one route | Medium | Correlate with releases and upstream health |

Incident flow is New → Triaged → Investigating → Resolved → Closed. Allow Triaged → Closed for documented false positives and Closed → Investigating for reopen. Acknowledging an alert does not resolve the incident. P0 responses are notifications and evidence capture only. No automatic isolation, blocking based on alerts, workload changes or production shutdown.

## 4. Implementation architecture

| Component | Proposed implementation | Contract |
|---|---|---|
| Console | Vue 3, TypeScript, Vite, accessible components | Same-origin REST /api/v1, SSE invalidation with reconnect and refetch |
| Controller | Rust, Tokio, Axum, SQLx, PostgreSQL | Authorization, approvals, audit, deployment coordinator, incident workflow |
| Proxy | Separate Rust Pingora process | Local immutable routing snapshot, health state, metrics, no database calls on request path |
| Agent | Rust with Bollard behind a typed adapter | Outbound mTLS to controller, limited inventory and change commands, scoped node identity |
| Collector | Rust worker, authenticated Falco input | Redaction, durable bounded spool, retry and deduplication |
| Observability | Prometheus plus indexed PostgreSQL event partitions for pilot | Store security events and sampled access metadata, never every request body |

Run proxy and admin listeners on separate networks. Expose only proxy ports 80/443 externally. Bind console to loopback in development and a private TLS endpoint in deployment. Use rootless processes where possible. Separate Docker access and telemetry privileges. Never grant the proxy access to administrator credentials.

**Publishing protocol.** Save immutable candidate with expected active revision. Compile and validate. Obtain approval for the exact digest. Serialize publish jobs per gateway. Stage on proxy, verify digest and persist snapshot atomically before acknowledging activation. Swap the in-memory routing table for new requests. Track desired and observed revisions separately. On lost acknowledgement query observed state before any retry. On restart load the last verified local snapshot, refuse an invalid one and report readiness false if none exists. Store encrypted certificate material separately with versioned references. Validate certificate availability again before rollback.

**Failure behavior.** A controller or database outage must leave existing proxy traffic working. Fail closed on administrative writes when authorization or audit cannot be persisted. Spool redacted events locally up to 256 MiB per collector. Report dropped counts and source gaps after overflow. Reconcile inventory after reconnect. Historical Docker events alone cannot guarantee complete coverage.

## 5. Minimum persistent model

Use UUID primary keys, UTC timestamps, foreign keys, scoped indexes and explicit migrations. Every mutable aggregate has a monotonically increasing version. Use transactional outbox records for jobs and notifications.

| Tables | Key fields and invariants |
|---|---|
| users, sessions, role_grants | user_id, scope_type, scope_id, role, expiry, revoked_at |
| clusters, agents, nodes | cluster_id, external_id, role, availability, last_seen, certificate_fingerprint. Unique external identity per cluster |
| services, tasks, service_snapshots | cluster_id, docker_service_id, spec_version, desired, observed, task_node_id, redacted_spec |
| routes, pools, targets, policies, certificates | gateway_id, host, prefix, pool_id, service_id, policy_id, secret_ref, expires_at. Unique active normalized host/prefix per gateway |
| revisions, approvals, jobs, outbox | base_revision, digest, redacted_diff, requestor, approver, expires_at, idempotency_key, observed_revision, status |
| events, rule_versions, alerts, alert_evidence | source_id, event_id, observed_at, received_at, scope, entity, severity, rule_version, group_key. Deduplicate source_id/event_id across partitions |
| incidents, incident_alerts, incident_history | owner, state, resolution, actor, event_time, note. History is append-only |
| audit_log, notification_deliveries | actor, action, scope, result, request_id, payload_digest, delivery_id, attempts. Restrict deletion to retention worker |

Initial configurable retention is 30 days for events, 90 days for alerts and 365 days for audits and incident history. Preserve redacted evidence linked to open incidents. Keep only necessary personal data. Confirm local retention requirements before production.

## 6. API contract for the first build

Prefix every endpoint with /api/v1. Generate OpenAPI from actual handlers and validate the frontend against it. All writes require authenticated authorization and CSRF protection for browser sessions, except initial login and local bootstrap. Machine endpoints require scoped mTLS. Use If-Match on existing resources and Idempotency-Key for operations. Reusing a key with different content returns 409.

| Method | Path | Result |
|---|---|---|
| POST / DELETE | /session | Create or revoke session |
| GET | /overview, /topology, /metrics/summary | Scoped time series, coverage and links |
| GET / POST | /routes, /pools, /policies | List or create draft resources |
| GET / PATCH | /routes/{id} | Read or edit a draft, including disable/archive |
| POST | /routes/{id}/simulate, /pools/{id}/probe | Prediction or authorized connectivity test |
| POST | /certificates | Multipart PEM upload, return metadata only |
| GET / POST | /revisions | List or freeze a candidate with validation and diff |
| POST | /changes | Propose publish, rollback, scale, drain, activate or service update |
| POST | /changes/{id}/approve, /changes/{id}/execute | Approve digest or enqueue authorized work |
| GET | /jobs/{id}, /audit | Progress and redacted evidence |
| POST | /clusters, /agents/enroll | Register cluster or redeem enrollment token using bootstrap trust |
| GET | /clusters/{id}/nodes, /clusters/{id}/services, /services/{id}/tasks | Current inventory with freshness |
| POST / GET | /events | Batch ingestion by collectors or analyst search |
| GET | /alerts, /rules, /incidents | Scoped lists with cursor pagination |
| POST | /incidents, /incidents/{id}/transitions, /incidents/{id}/notes | Create, assign via transition or document case |
| GET | /stream | Authorized SSE changes, no secrets |

Example draft route body for POST /routes

```json
{
  "host": "grafana.example.test",
  "prefix": "/",
  "pool_id": "10000000-0000-4000-8000-000000000001",
  "certificate_id": "20000000-0000-4000-8000-000000000002",
  "policy_id": "30000000-0000-4000-8000-000000000003",
  "strip_prefix": false,
  "websocket": true,
  "force_https": true
}
```

Example normalized event for the isolated demo

```json
{
  "source_id": "demo-collector-01",
  "event_id": "evt-001",
  "observed_at": "2026-12-18T02:00:00Z",
  "cluster_id": "40000000-0000-4000-8000-000000000004",
  "service_id": "50000000-0000-4000-8000-000000000005",
  "kind": "runtime.unexpected_shell",
  "source": "falco",
  "simulated": true
}
```

Return 201 on creation, 202 plus job ID for queued operations, 401/403 for access failures, 409 for incompatible state, 412 for stale If-Match, 422 for invalid fields and 503 for unavailable dependencies. Errors contain code, safe message, field errors and request_id. Jobs progress through queued, running and succeeded, failed, partial or unknown. Unknown requires reconciliation. Reject simulated inputs on real ingestion endpoints.

## 7. Quality gates

These are proposed targets to measure, not results.

- **Proxy continuity.** During 100 valid and 20 invalid route updates, maintain a WebSocket for 5 minutes and send 10,000 HTTP requests to a stable route. Expect zero configuration-induced failures. Repeat with the controller stopped.
- **Performance.** On a dedicated 4 vCPU, 8 GiB Linux proxy host, compare direct and proxied 1 KiB HTTP responses over keep-alive at 1,000 requests/s for 10 minutes after warm-up. Target p95 latency increase under 5 ms. Record hardware, load generator, errors and distribution. Test TLS separately.
- **Alerting.** Sustain 100 events/s for 10 minutes. Target p95 under 10 seconds from receipt of a qualifying event to alert persistence. Replay the entire batch and verify zero duplicate evidence links.
- **Identity.** Argon2id password hashes, secure HttpOnly SameSite cookies, idle timeout 30 minutes, session revocation, CSRF checks and login throttling. No shared default passwords. Redact tokens, cookies, keys, query values and environment secrets before persistence.
- **Recovery.** Restore database, protected key references and active configuration into an isolated environment. Demonstrate rollback and document restore time. Never use production credentials in fixtures.
- **Delivery.** Require reproducible locked builds, migrations, formatting, linting, unit tests, API tests, browser tests and a documented manual acceptance run. Record skipped tests explicitly.

## 8. Implementation milestones

| Stage | Deliverable | Exit evidence |
|---|---|---|
| M0 | Cargo workspace, Vue app, local Compose, migrations, one-time bootstrap, CI | Fresh checkout starts locally. Unauthorized routes fail and health checks pass. |
| M1 | Real HTTP proxy plus browser route editor, simulator and versioned publish | Two fixture backends receive traffic. Invalid draft leaves route unchanged. Demonstrate rollback. |
| M2 | TLS, health checks, WebSockets, limits, permissions, approvals | PX-01 through PX-06 pass, including continuity and role tests. |
| M3 | Swarm inventory, discovery, scale, drain and service rollout | SW-01 through SW-06 pass against fixtures and an isolated disposable Swarm. Record integration gaps separately. |
| M4 | Telemetry, rules, incidents, notifications, topology | SOC-01 through SOC-06 and UI-01 through UI-03 pass with seeded and live local events. |
| M5 | Hardening and pilot handoff | Section 7 report, restore drill, operator guide, limitations and requirement-to-test matrix. |

## 9. End-to-end sign-off

1. Bootstrap an administrator and create an operator and analyst. Verify the analyst receives 403 on scale.
2. Connect the test Swarm. Select a service, preview the discovered endpoint and publish an HTTPS route. Confirm a real upstream response with a request ID.
3. Submit conflicting configuration and confirm the current revision still serves traffic. Approve a corrected production-labelled test change with a different account.
4. Scale a replicated fixture from two to three. Confirm the task list converges. Disconnect telemetry and verify a stale warning and blocked changes.
5. Replay the same test event twice. Confirm one alert, one evidence record and a visible simulated label. Link to the service, assign, document and resolve.
6. Roll back the route, stop the controller and confirm the proxy still serves the restored revision. Save redacted results against each requirement ID.

## 10. Deferred roadmap

**P1.** Multi-cluster switcher, stack YAML validation, Git deployment approvals, registry and image report integrations, volume inventory, backup scheduling, automated ACME renewal, OIDC, static hosting, cache controls, editable detection thresholds, incident PDF export and signed audit export.

**P2.** Cluster creation and membership administration, multi-proxy HA, progressive delivery, TCP/UDP streams, advanced WAF integration, ClickHouse and NATS if measured load warrants them, industrial dashboards and evidence-linked AI assistance. Review operational risk before any automated containment. Keep privileged remote shells outside the default product.

## Engineering references

- [NGINX configuration reload behavior](https://nginx.org/en/docs/control.html)
- [Cloudflare Pingora](https://github.com/cloudflare/pingora)
- [Docker Swarm administration](https://docs.docker.com/engine/swarm/admin_guide/)
- [Docker daemon access](https://docs.docker.com/engine/security/protect-access/)
- [Docker events](https://docs.docker.com/reference/cli/docker/system/events/)
- [Worker drain behavior](https://docs.docker.com/engine/swarm/swarm-tutorial/drain-node/)
- [Falco runtime monitoring](https://falco.org/docs/)
