# Operator guide

This guide covers deployment, day-to-day operation, migrations, backup and restore, upgrades and troubleshooting.
Commands assume the repository root.

## 1. Components and network placement

| Component | Listens | Place it on |
|---|---|---|
| Controller console/API | `RUSTGATE_LISTEN` (8088) | management network, behind a TLS terminator for anything beyond loopback |
| Controller agent listener | `RUSTGATE_AGENT_LISTEN` (8443, mTLS) | network reachable by Swarm managers and Falco nodes only |
| Proxy data plane | `RUSTGATE_PROXY_HTTP` / `_HTTPS` | public or edge network |
| Proxy admin API | `RUSTGATE_PROXY_ADMIN` (9180, bearer token) | private management network only, never published |
| PostgreSQL | 5432 | data network reachable only by the controller |
| Agent | outbound only | a Swarm manager host. It needs the manager API endpoint |
| Collector | outbound only | each node running Falco |

`deploy/compose.yaml` implements this with separate `data`, `mgmt`, `agents` and `apps` networks. `data` and `mgmt` are internal.
No component mounts a Docker socket. The agent connects only to the endpoint given with `--docker-host`, which must start with `unix://` or `tcp://`.

## 2. First start

1. Create the secrets with `scripts/gen-secrets.sh`. This writes the master key, the proxy admin token and the database password.
   The master key encrypts certificate private keys, webhook signing secrets and the internal CA key. Store it with your database backups: without it those secrets cannot be decrypted.
2. Start the services. The controller applies migrations automatically at start-up.
3. Create the first administrator. Bootstrap is accepted only from loopback, and only while no user exists.
   - Local binary: open `http://127.0.0.1:8088` and use the bootstrap form.
   - Container: `docker compose -f deploy/compose.yaml exec -T controller rustgate-controller bootstrap-admin --username admin < password-file`
4. Create named accounts, one per person. Grant roles (viewer, developer, operator, analyst, administrator) globally or scoped to a cluster, gateway or service. There are no shared default passwords.
5. In **Settings → Gateway networks**, add the approved upstream networks (CIDRs), the trusted proxies (used for X-Forwarded-For) and the management networks.
6. The gateway starts in `development`. When it is ready for production, propose **production activation** from the same page. A second administrator must approve it, and from then on every publish and rollback requires independent approval.

## 3. Enrolling a Swarm agent and a collector

1. In **Swarm**, register the cluster (environment and maximum replicas).
2. Under **Agents & enrollment**, create a single-use token. It is valid for 5 to 1440 minutes. Copy the token and the controller CA, which is shown once.
3. On the manager host, enroll the agent and then run it:

```bash
rustgate-agent --controller https://controller.example:8443 --state-dir /var/lib/rustgate-agent \
  enroll --token-file token --ca-file controller-ca.pem --name mgr1-agent
```

```bash
rustgate-agent --controller https://controller.example:8443 --state-dir /var/lib/rustgate-agent \
  run --docker-host unix:///var/run/docker.sock
```

   The agent writes its key with mode 0600. Delete the token file after enrollment, because the token cannot be reused.
4. Approve the expected manager nodes (**Approved manager nodes**). A manager that joins without approval raises SWM-01.
5. Collectors enroll the same way (`rustgate-collector … enroll`, then `run --input /var/log/falco/events.json --node <name>`). The spool is bounded to 256 MiB by default. Dropped events are counted and reported.
6. To revoke an identity, use **Revoke**. Revocation takes effect on the next request; certificates are checked against the database on every call.

## 4. Changing routes safely

Draft → **Create revision** (validated, immutable, redacted diff) → **Propose publish** → approval (production) → **Execute** with an idempotency key → the job pushes a verified snapshot to the proxy.
If the snapshot is invalid, the proxy rejects it and keeps serving the previous revision.
To restore an older configuration, propose a rollback from **Changes → Revisions**. The rollback is published as a new revision number with the old content.
The proxy keeps serving its active revision when the controller is stopped, and it reloads the revision from its state directory after a restart.

## 5. Migrations

- Migrations live in `migrations/` and are embedded in the controller binary. They are applied in order at every start (`sqlx` migrator, recorded in `_sqlx_migrations`).
- Migrations are forward-only. To undo a migration, restore a backup taken before the upgrade (section 6).
- `audit_log` and `incident_history` are append-only. Database triggers reject UPDATE and DELETE on them.
- To apply migrations without starting the service, run the new controller against a copy of the database. Start-up stops after a migration failure.

## 6. Backup and restore

The state that must be backed up consists of:

| Item | Where |
|---|---|
| PostgreSQL database | `pg_dump -Fc` |
| Master key | `RUSTGATE_MASTER_KEY_FILE`, needed to decrypt stored secrets |
| Proxy admin token | `RUSTGATE_PROXY_ADMIN_TOKEN_FILE` |
| Proxy state directory | `RUSTGATE_PROXY_STATE_DIR` (`snapshot.json` plus certificates, mode 0600). This is optional, because the active revision can be re-published from the database |

To back up:

```bash
pg_dump -Fc -f rustgate.dump "$RUSTGATE_DATABASE_URL"
```

Then copy the key files and the proxy state directory to the same protected location.

To restore into an isolated environment:

1. Create an empty database and restore the dump into it: `pg_restore --no-owner -d <url> rustgate.dump`.
2. Copy the master key, the proxy token and the proxy state directory into place.
3. Start the proxy first, which immediately serves the restored snapshot, then the controller.
4. Verify:
   - you can log in
   - **Overview** shows the expected active revision and `in sync`
   - **Settings → Audit log** shows entries continuing from before the backup
5. Re-enroll the agents if the controller's agent endpoint changed. The internal CA is restored with the database, so existing agent certificates stay valid.

`make restore-drill` runs this procedure end to end on local resources and prints the timings (see `docs/pilot-report.md`).

## 7. Upgrades

1. Take a backup (section 6).
2. Upgrade the proxy first. It accepts snapshots from the current controller.
3. Upgrade the controller, which applies migrations on start.
4. Upgrade the agents and collectors.
5. If anything fails, restore the backup and redeploy the previous images. Migrations have no down scripts.

## 8. Health, monitoring and troubleshooting

- `GET /healthz` reports liveness and `GET /readyz` reports database readiness. Container images run `rustgate-controller healthcheck` and `rustgate-proxy healthcheck`.
- The **Overview** marks proxy, inventory and telemetry state that is not current as `unknown` or `stale`. It never shows a stale value as healthy.
  - The proxy is stale after 30 s without a status poll.
  - Swarm inventory is stale after `RUSTGATE_STALE_AFTER_SECS` (90 s). Stale inventory blocks mutations.
- A coverage gap (TEL-01) opens when a collector heartbeat is missing for 90 s.
- Logs are JSON on stdout. Secrets, cookies, tokens and query values are redacted before persistence.

| Symptom | Check |
|---|---|
| Publish refused with `revision_not_valid` | The revision issues list. Upstream targets must resolve inside approved networks, and metadata or link-local addresses are always blocked |
| Execute returns 409 `drift` | The resource changed after approval. Create a new change |
| Propose or execute returns 409 `inventory_stale` or `quorum_blocked` | The agent is not reporting, or manager quorum is at risk. Restore connectivity first |
| Login returns 429 | Throttling: 5 failures per user or 20 per source in 15 minutes |
| Webhook deliveries `exhausted` | The host must be HTTPS and in `RUSTGATE_WEBHOOK_ALLOWLIST`. Use **Retry** after fixing it |
