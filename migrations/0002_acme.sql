-- Automatic HTTPS (WS-02): ACME account, orders, and where a certificate came from.

ALTER TABLE certificates ADD COLUMN source TEXT NOT NULL DEFAULT 'upload' CHECK (source IN ('upload', 'acme'));
-- Names an ACME certificate is renewed for.
ALTER TABLE certificates ADD COLUMN acme_hosts TEXT[];

-- One ACME account per controller. The CA directory comes from configuration; the
-- terms of service are accepted in the console by an administrator.
CREATE TABLE acme_account (
    id                     BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    directory_url          TEXT NOT NULL,
    contact_email          TEXT,
    credentials_secret_id  UUID NOT NULL REFERENCES secrets(id),
    tos_agreed_by          UUID REFERENCES users(id),
    tos_agreed_at          TIMESTAMPTZ NOT NULL,
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE acme_orders (
    id              UUID PRIMARY KEY,
    gateway_id      UUID NOT NULL REFERENCES gateways(id),
    hosts           TEXT[] NOT NULL,
    purpose         TEXT NOT NULL CHECK (purpose IN ('issue', 'renew')),
    certificate_id  UUID REFERENCES certificates(id),
    status          TEXT NOT NULL CHECK (status IN ('pending', 'valid', 'failed')),
    step            TEXT NOT NULL DEFAULT 'queued',
    -- Stable code for the console (acme_unreachable, acme_rate_limited, acme_failed, ...).
    error_code      TEXT,
    -- CA problem detail: untrusted text, truncated, shown as data only.
    error           TEXT,
    requested_by    UUID REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- At most one order in flight per gateway and name set.
CREATE UNIQUE INDEX acme_orders_inflight ON acme_orders(gateway_id, hosts) WHERE status = 'pending';
CREATE INDEX acme_orders_recent ON acme_orders(gateway_id, created_at DESC);
