-- RustGate initial schema (P0). UUID keys, UTC timestamps, explicit versions.

CREATE TABLE system_state (
    key         TEXT PRIMARY KEY,
    value       JSONB NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------------ identity
CREATE TABLE users (
    id             UUID PRIMARY KEY,
    username       TEXT NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9._-]{3,64}$'),
    display_name   TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_at    TIMESTAMPTZ,
    version        BIGINT NOT NULL DEFAULT 1
);

CREATE TABLE sessions (
    id            UUID PRIMARY KEY,
    user_id       UUID NOT NULL REFERENCES users(id),
    token_hash    TEXT NOT NULL UNIQUE,
    csrf_token    TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ,
    source_ip     TEXT
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE role_grants (
    id          UUID PRIMARY KEY,
    user_id     UUID NOT NULL REFERENCES users(id),
    role        TEXT NOT NULL CHECK (role IN ('viewer','developer','operator','analyst','administrator')),
    scope_type  TEXT NOT NULL CHECK (scope_type IN ('global','cluster','gateway','service')),
    scope_id    UUID,
    expires_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    granted_by  UUID REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((scope_type = 'global') = (scope_id IS NULL))
);
CREATE INDEX role_grants_user ON role_grants(user_id) WHERE revoked_at IS NULL;

CREATE TABLE login_attempts (
    id          BIGSERIAL PRIMARY KEY,
    username    TEXT NOT NULL,
    source_ip   TEXT NOT NULL,
    success     BOOLEAN NOT NULL,
    at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX login_attempts_recent ON login_attempts(username, at);
CREATE INDEX login_attempts_source ON login_attempts(source_ip, at);

-- ------------------------------------------------------------------ secrets
-- Encrypted material (AES-256-GCM). Never returned by any API.
CREATE TABLE secrets (
    id          UUID PRIMARY KEY,
    kind        TEXT NOT NULL,
    key_id      TEXT NOT NULL,
    nonce       BYTEA NOT NULL,
    ciphertext  BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------------ clusters & inventory
CREATE TABLE clusters (
    id            UUID PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    environment   TEXT NOT NULL CHECK (environment IN ('development','production')),
    swarm_id      TEXT,
    simulated     BOOLEAN NOT NULL DEFAULT false,
    last_sync_at  TIMESTAMPTZ,
    max_replicas  INT NOT NULL DEFAULT 20,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    version       BIGINT NOT NULL DEFAULT 1
);

CREATE TABLE enrollment_tokens (
    id          UUID PRIMARY KEY,
    cluster_id  UUID NOT NULL REFERENCES clusters(id),
    token_hash  TEXT NOT NULL UNIQUE,
    kind        TEXT NOT NULL CHECK (kind IN ('agent','collector')),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_by  UUID REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE agents (
    id                       UUID PRIMARY KEY,
    cluster_id               UUID NOT NULL REFERENCES clusters(id),
    kind                     TEXT NOT NULL CHECK (kind IN ('agent','collector')),
    name                     TEXT NOT NULL,
    certificate_fingerprint  TEXT NOT NULL UNIQUE,
    certificate_pem          TEXT NOT NULL,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at             TIMESTAMPTZ,
    revoked_at               TIMESTAMPTZ
);

CREATE TABLE nodes (
    id                    UUID PRIMARY KEY,
    cluster_id            UUID NOT NULL REFERENCES clusters(id),
    external_id           TEXT NOT NULL,
    hostname              TEXT NOT NULL,
    role                  TEXT NOT NULL,
    availability          TEXT NOT NULL,
    state                 TEXT NOT NULL,
    manager_reachability  TEXT,
    leader                BOOLEAN NOT NULL DEFAULT false,
    spec_version          BIGINT NOT NULL,
    nano_cpus             BIGINT,
    memory_bytes          BIGINT,
    labels                JSONB NOT NULL DEFAULT '{}',
    engine_version        TEXT,
    address               TEXT,
    first_seen_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    removed_at            TIMESTAMPTZ,
    UNIQUE (cluster_id, external_id)
);

CREATE TABLE services (
    id                    UUID PRIMARY KEY,
    cluster_id            UUID NOT NULL REFERENCES clusters(id),
    external_id           TEXT NOT NULL,
    name                  TEXT NOT NULL,
    mode                  TEXT NOT NULL,
    replicas              BIGINT,
    spec_version          BIGINT NOT NULL,
    image                 TEXT NOT NULL,
    networks              JSONB NOT NULL DEFAULT '[]',
    published_ports       JSONB NOT NULL DEFAULT '[]',
    constraints           JSONB NOT NULL DEFAULT '[]',
    reserve_nano_cpus     BIGINT NOT NULL DEFAULT 0,
    reserve_memory_bytes  BIGINT NOT NULL DEFAULT 0,
    labels                JSONB NOT NULL DEFAULT '{}',
    update_state          TEXT,
    update_message        TEXT,
    previous_image        TEXT,
    running_tasks         BIGINT NOT NULL DEFAULT 0,
    allowed_published_ports JSONB NOT NULL DEFAULT '[]',
    first_seen_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    removed_at            TIMESTAMPTZ,
    UNIQUE (cluster_id, external_id)
);

CREATE TABLE tasks (
    id                UUID PRIMARY KEY,
    cluster_id        UUID NOT NULL REFERENCES clusters(id),
    external_id       TEXT NOT NULL,
    service_id        UUID NOT NULL REFERENCES services(id),
    node_id           UUID REFERENCES nodes(id),
    slot              BIGINT,
    desired_state     TEXT NOT NULL,
    state             TEXT NOT NULL,
    message           TEXT,
    error             TEXT,
    container_id      TEXT,
    image             TEXT,
    addresses         JSONB NOT NULL DEFAULT '[]',
    updated_at        TIMESTAMPTZ,
    last_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (cluster_id, external_id)
);
CREATE INDEX tasks_service ON tasks(service_id);

CREATE TABLE service_snapshots (
    id             UUID PRIMARY KEY,
    service_id     UUID NOT NULL REFERENCES services(id),
    spec_version   BIGINT NOT NULL,
    redacted_spec  JSONB NOT NULL,
    captured_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (service_id, spec_version)
);

CREATE TABLE networks (
    id           UUID PRIMARY KEY,
    cluster_id   UUID NOT NULL REFERENCES clusters(id),
    external_id  TEXT NOT NULL,
    name         TEXT NOT NULL,
    driver       TEXT NOT NULL,
    scope        TEXT NOT NULL,
    attachable   BOOLEAN NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (cluster_id, external_id)
);

-- ------------------------------------------------------------------ gateway configuration
CREATE TABLE gateways (
    id                   UUID PRIMARY KEY,
    name                 TEXT NOT NULL UNIQUE,
    environment          TEXT NOT NULL CHECK (environment IN ('development','production')),
    cluster_id           UUID REFERENCES clusters(id),
    trusted_proxies      TEXT[] NOT NULL DEFAULT '{}',
    approved_networks    TEXT[] NOT NULL DEFAULT '{}',
    management_networks  TEXT[] NOT NULL DEFAULT '{}',
    proxy_networks       TEXT[] NOT NULL DEFAULT '{}',
    proxy_admin_url      TEXT NOT NULL,
    active_revision      BIGINT NOT NULL DEFAULT 0,
    acknowledged_digest  TEXT,
    observed_revision    BIGINT,
    observed_digest      TEXT,
    observed_at          TIMESTAMPTZ,
    proxy_ready          BOOLEAN,
    deploying            BOOLEAN NOT NULL DEFAULT false,
    last_status          JSONB,
    version              BIGINT NOT NULL DEFAULT 1,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE pools (
    id               UUID PRIMARY KEY,
    gateway_id       UUID NOT NULL REFERENCES gateways(id),
    name             TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('static','swarm')),
    targets          JSONB NOT NULL DEFAULT '[]',
    tls              BOOLEAN NOT NULL DEFAULT false,
    tls_server_name  TEXT,
    health           JSONB NOT NULL,
    timeouts         JSONB NOT NULL,
    max_body_bytes   BIGINT NOT NULL,
    cluster_id       UUID REFERENCES clusters(id),
    service_id       UUID REFERENCES services(id),
    service_port     INT,
    endpoint_mode    TEXT,
    version          BIGINT NOT NULL DEFAULT 1,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    archived_at      TIMESTAMPTZ
);
CREATE UNIQUE INDEX pools_name ON pools(gateway_id, name) WHERE archived_at IS NULL;

CREATE TABLE policies (
    id            UUID PRIMARY KEY,
    gateway_id    UUID NOT NULL REFERENCES gateways(id),
    name          TEXT NOT NULL,
    allow_cidrs   TEXT[] NOT NULL DEFAULT '{}',
    deny_cidrs    TEXT[] NOT NULL DEFAULT '{}',
    rate_per_sec  INT,
    burst         INT,
    version       BIGINT NOT NULL DEFAULT 1,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    archived_at   TIMESTAMPTZ
);
CREATE UNIQUE INDEX policies_name ON policies(gateway_id, name) WHERE archived_at IS NULL;

CREATE TABLE certificates (
    id               UUID PRIMARY KEY,
    gateway_id       UUID NOT NULL REFERENCES gateways(id),
    name             TEXT NOT NULL,
    current_version  BIGINT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    archived_at      TIMESTAMPTZ,
    version          BIGINT NOT NULL DEFAULT 1
);

CREATE TABLE certificate_versions (
    id                  UUID PRIMARY KEY,
    certificate_id      UUID NOT NULL REFERENCES certificates(id),
    version             BIGINT NOT NULL,
    subject             TEXT NOT NULL,
    issuer              TEXT NOT NULL,
    sans                TEXT[] NOT NULL,
    fingerprint_sha256  TEXT NOT NULL,
    not_before          TIMESTAMPTZ NOT NULL,
    not_after           TIMESTAMPTZ NOT NULL,
    cert_pem            TEXT NOT NULL,
    key_secret_id       UUID NOT NULL REFERENCES secrets(id),
    alerted_threshold   INT,
    created_by          UUID REFERENCES users(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (certificate_id, version)
);

CREATE TABLE routes (
    id              UUID PRIMARY KEY,
    gateway_id      UUID NOT NULL REFERENCES gateways(id),
    host            TEXT NOT NULL,
    prefix          TEXT NOT NULL,
    pool_id         UUID NOT NULL REFERENCES pools(id),
    policy_id       UUID REFERENCES policies(id),
    certificate_id  UUID REFERENCES certificates(id),
    strip_prefix    BOOLEAN NOT NULL DEFAULT false,
    websocket       BOOLEAN NOT NULL DEFAULT false,
    force_https     BOOLEAN NOT NULL DEFAULT false,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    archived_at     TIMESTAMPTZ,
    version         BIGINT NOT NULL DEFAULT 1,
    created_by      UUID REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Unique normalized host/prefix among non-archived routes per gateway (PX-01).
CREATE UNIQUE INDEX routes_host_prefix ON routes(gateway_id, host, prefix) WHERE archived_at IS NULL;

-- ------------------------------------------------------------------ change control
CREATE TABLE revisions (
    id              UUID PRIMARY KEY,
    gateway_id      UUID NOT NULL REFERENCES gateways(id),
    number          BIGINT NOT NULL,
    base_revision   BIGINT NOT NULL,
    snapshot        JSONB NOT NULL,
    digest          TEXT NOT NULL,
    content_digest  TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('valid','invalid','published','failed')),
    issues          JSONB NOT NULL DEFAULT '[]',
    redacted_diff   JSONB NOT NULL DEFAULT '[]',
    source          TEXT NOT NULL CHECK (source IN ('candidate','rollback')),
    rollback_of     UUID REFERENCES revisions(id),
    created_by      UUID REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at    TIMESTAMPTZ,
    UNIQUE (gateway_id, number)
);

CREATE TABLE changes (
    id             UUID PRIMARY KEY,
    kind           TEXT NOT NULL,
    resource_type  TEXT NOT NULL,
    resource_id    TEXT NOT NULL,
    gateway_id     UUID REFERENCES gateways(id),
    cluster_id     UUID REFERENCES clusters(id),
    service_id     UUID REFERENCES services(id),
    environment    TEXT NOT NULL,
    payload        JSONB NOT NULL,
    base_version   BIGINT NOT NULL,
    digest         TEXT NOT NULL,
    summary        TEXT NOT NULL,
    requires_approval BOOLEAN NOT NULL,
    requested_by   UUID NOT NULL REFERENCES users(id),
    status         TEXT NOT NULL CHECK (status IN ('pending_approval','approved','ready','queued','succeeded','failed','rejected','expired','partial','unknown','cancelled')),
    job_id         UUID,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    version        BIGINT NOT NULL DEFAULT 1
);
CREATE INDEX changes_status ON changes(status, created_at);

CREATE TABLE approvals (
    id            UUID PRIMARY KEY,
    change_id     UUID NOT NULL REFERENCES changes(id),
    approver      UUID NOT NULL REFERENCES users(id),
    digest        TEXT NOT NULL,
    base_version  BIGINT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ,
    UNIQUE (change_id, approver)
);

CREATE TABLE jobs (
    id                 UUID PRIMARY KEY,
    change_id          UUID REFERENCES changes(id),
    kind               TEXT NOT NULL,
    status             TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','failed','partial','unknown')),
    progress           JSONB NOT NULL DEFAULT '{}',
    error              TEXT,
    attempts           INT NOT NULL DEFAULT 0,
    created_by         UUID REFERENCES users(id),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at         TIMESTAMPTZ,
    finished_at        TIMESTAMPTZ,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX jobs_status ON jobs(status, created_at);

CREATE TABLE idempotency_keys (
    user_id         UUID NOT NULL REFERENCES users(id),
    key             TEXT NOT NULL,
    request_digest  TEXT NOT NULL,
    response_status INT NOT NULL,
    response_body   JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, key)
);

-- Transactional outbox for jobs and notifications.
CREATE TABLE outbox (
    id            BIGSERIAL PRIMARY KEY,
    topic         TEXT NOT NULL,
    payload       JSONB NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    available_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at  TIMESTAMPTZ,
    attempts      INT NOT NULL DEFAULT 0,
    last_error    TEXT
);
CREATE INDEX outbox_pending ON outbox(available_at) WHERE processed_at IS NULL;

CREATE TABLE agent_commands (
    id            UUID PRIMARY KEY,
    cluster_id    UUID NOT NULL REFERENCES clusters(id),
    job_id        UUID REFERENCES jobs(id),
    command       JSONB NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending','delivered','succeeded','failed','rejected','unknown')),
    result        JSONB,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at  TIMESTAMPTZ,
    completed_at  TIMESTAMPTZ
);
CREATE INDEX agent_commands_pending ON agent_commands(cluster_id, status);

-- ------------------------------------------------------------------ SOC
-- Cross-partition deduplication of (source_id, event_id).
CREATE TABLE event_keys (
    source_id    TEXT NOT NULL,
    event_id     TEXT NOT NULL,
    event_pk     UUID NOT NULL,
    received_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (source_id, event_id)
);

CREATE TABLE events (
    id           UUID NOT NULL,
    source_id    TEXT NOT NULL,
    event_id     TEXT NOT NULL,
    observed_at  TIMESTAMPTZ NOT NULL,
    received_at  TIMESTAMPTZ NOT NULL,
    cluster_id   UUID,
    service_id   UUID,
    node         TEXT,
    route_id     UUID,
    request_id   TEXT,
    kind         TEXT NOT NULL,
    source       TEXT NOT NULL,
    severity     TEXT NOT NULL DEFAULT 'info',
    simulated    BOOLEAN NOT NULL DEFAULT false,
    late         BOOLEAN NOT NULL DEFAULT false,
    attributes   JSONB NOT NULL DEFAULT '{}',
    PRIMARY KEY (received_at, id)
) PARTITION BY RANGE (received_at);
CREATE TABLE events_default PARTITION OF events DEFAULT;
CREATE INDEX events_observed ON events(observed_at, id);
CREATE INDEX events_scope ON events(cluster_id, observed_at);
CREATE INDEX events_kind ON events(kind, observed_at);
CREATE INDEX events_service ON events(service_id, observed_at);
CREATE INDEX events_route ON events(route_id, observed_at);

CREATE TABLE event_sources (
    source_id       TEXT PRIMARY KEY,
    cluster_id      UUID,
    agent_id        UUID REFERENCES agents(id),
    node            TEXT,
    kind            TEXT NOT NULL,
    last_seen_at    TIMESTAMPTZ NOT NULL,
    dropped_total   BIGINT NOT NULL DEFAULT 0,
    spool_bytes     BIGINT NOT NULL DEFAULT 0,
    gap_open        BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE rule_versions (
    id          UUID PRIMARY KEY,
    rule_id     TEXT NOT NULL,
    version     INT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    definition  JSONB NOT NULL,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (rule_id, version)
);

CREATE TABLE alerts (
    id                 UUID PRIMARY KEY,
    rule_id            TEXT NOT NULL,
    rule_version       INT NOT NULL,
    cluster_id         UUID,
    service_id         UUID,
    route_id           UUID,
    entity             TEXT NOT NULL,
    group_key          TEXT NOT NULL,
    severity           TEXT NOT NULL,
    title              TEXT NOT NULL,
    status             TEXT NOT NULL CHECK (status IN ('open','acknowledged','closed')),
    first_seen         TIMESTAMPTZ NOT NULL,
    last_seen          TIMESTAMPTZ NOT NULL,
    earliest_event_at  TIMESTAMPTZ,
    detected_at        TIMESTAMPTZ NOT NULL,
    count              BIGINT NOT NULL DEFAULT 0,
    simulated          BOOLEAN NOT NULL DEFAULT false,
    notifications_suppressed BOOLEAN NOT NULL DEFAULT false,
    version            BIGINT NOT NULL DEFAULT 1
);
CREATE INDEX alerts_group ON alerts(group_key, detected_at);
CREATE INDEX alerts_status ON alerts(status, severity);

CREATE TABLE alert_evidence (
    alert_id    UUID NOT NULL REFERENCES alerts(id),
    source_id   TEXT NOT NULL,
    event_id    TEXT NOT NULL,
    event_pk    UUID NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (alert_id, source_id, event_id)
);

CREATE TABLE incidents (
    id           UUID PRIMARY KEY,
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,
    state        TEXT NOT NULL CHECK (state IN ('new','triaged','investigating','resolved','closed')),
    owner        UUID REFERENCES users(id),
    resolution   TEXT,
    outcome      TEXT,
    cluster_id   UUID,
    created_by   UUID NOT NULL REFERENCES users(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at  TIMESTAMPTZ,
    closed_at    TIMESTAMPTZ,
    version      BIGINT NOT NULL DEFAULT 1
);

CREATE TABLE incident_alerts (
    incident_id  UUID NOT NULL REFERENCES incidents(id),
    alert_id     UUID NOT NULL REFERENCES alerts(id),
    PRIMARY KEY (incident_id, alert_id)
);

CREATE TABLE incident_history (
    id           BIGSERIAL PRIMARY KEY,
    incident_id  UUID NOT NULL REFERENCES incidents(id),
    actor        UUID REFERENCES users(id),
    event_time   TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind         TEXT NOT NULL,
    from_state   TEXT,
    to_state     TEXT,
    note         TEXT,
    details      JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX incident_history_incident ON incident_history(incident_id, id);

CREATE TABLE audit_log (
    id              BIGSERIAL PRIMARY KEY,
    at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor           UUID,
    actor_name      TEXT,
    action          TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     TEXT,
    scope           JSONB NOT NULL DEFAULT '{}',
    result          TEXT NOT NULL CHECK (result IN ('allowed','denied','succeeded','failed')),
    request_id      TEXT,
    payload_digest  TEXT,
    details         JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_at ON audit_log(at);

CREATE TABLE webhooks (
    id             UUID PRIMARY KEY,
    name           TEXT NOT NULL,
    url            TEXT NOT NULL,
    secret_id      UUID NOT NULL REFERENCES secrets(id),
    min_severity   TEXT NOT NULL DEFAULT 'high',
    enabled        BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    version        BIGINT NOT NULL DEFAULT 1
);

CREATE TABLE notification_deliveries (
    id               UUID PRIMARY KEY,
    webhook_id       UUID NOT NULL REFERENCES webhooks(id),
    alert_id         UUID REFERENCES alerts(id),
    payload          JSONB NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('pending','delivered','exhausted')),
    attempts         INT NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error       TEXT,
    last_status      INT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at     TIMESTAMPTZ
);
CREATE INDEX deliveries_due ON notification_deliveries(next_attempt_at) WHERE status = 'pending';

CREATE TABLE metric_samples (
    id            BIGSERIAL PRIMARY KEY,
    gateway_id    UUID NOT NULL REFERENCES gateways(id),
    route_id      UUID,
    sampled_at    TIMESTAMPTZ NOT NULL,
    window_secs   DOUBLE PRECISION NOT NULL,
    requests      BIGINT NOT NULL,
    errors_5xx    BIGINT NOT NULL,
    latency_buckets JSONB NOT NULL DEFAULT '[]'
);
CREATE INDEX metric_samples_time ON metric_samples(gateway_id, sampled_at);

-- ------------------------------------------------------------------ append-only enforcement
CREATE FUNCTION rustgate_append_only() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('rustgate.retention', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION rustgate_append_only();
CREATE TRIGGER incident_history_append_only BEFORE UPDATE OR DELETE ON incident_history
    FOR EACH ROW EXECUTE FUNCTION rustgate_append_only();
