# Operator guide

This guide covers deployment, day-to-day operation, migrations, backup and restore, upgrades and troubleshooting.
Commands assume the repository root.

## 1. Components and network placement

| Component | Listens | Place it on |
|---|---|---|
| Controller console/API | `RUSTGATE_LISTEN` (8088) | management network, behind a TLS terminator for anything beyond loopback |
| Controller agent listener | `RUSTGATE_AGENT_LISTEN` (8443, mTLS 1.3, X25519MLKEM768 only) | network reachable by Swarm managers and Falco nodes only |
| Proxy data plane | `RUSTGATE_PROXY_HTTP` / `_HTTPS` | public or edge network |
| Proxy admin API | `RUSTGATE_PROXY_ADMIN` (9180, TLS 1.3 X25519MLKEM768 only + bearer token) | private management network only, never published |
| PostgreSQL | 5432 | data network reachable only by the controller |
| Agent | outbound only | a Swarm manager host. It needs the manager API endpoint |
| Collector | outbound only | each node running Falco |

`deploy/compose.yaml` implements this with separate `data`, `mgmt`, `agents` and `apps` networks. `data` and `mgmt` are internal.
No component mounts a Docker socket. The agent connects only to the endpoint given with `--docker-host`, which must start with `unix://` or `tcp://`.

## 2. First start

The quickest way is `./install.sh` in the repository root. It performs steps 1–3 below with Docker Compose: secrets, start, and a first administrator with a random password in `deploy/secrets/admin-password`. Then continue at step 4. Run it again to update; data, secrets and users are kept. `--demo` starts the labelled demo instead. The steps below are the manual path, for binaries or your own orchestration.

1. Create the secrets with `scripts/gen-secrets.sh`. This writes the master key, the proxy admin token, the database password and the proxy admin TLS files (section 4b).
   The master key encrypts certificate private keys, webhook signing secrets and the internal CA key. Store it with your database backups: without it those secrets cannot be decrypted.
2. Start the services. The controller applies migrations automatically at start-up.
3. Create the first administrator. Bootstrap is accepted only from loopback, and only while no user exists.
   - Local binary: open `http://127.0.0.1:8088` and use the bootstrap form.
   - Container: `docker compose -f deploy/compose.yaml exec -T controller rustgate-controller bootstrap-admin --username admin < password-file`
4. Create named accounts, one per person. Grant roles (viewer, developer, operator, analyst, administrator) globally or scoped to a cluster, gateway or service. There are no shared default passwords.
5. In **Settings → Gateway networks**, add the approved upstream networks (CIDRs), the trusted proxies (used for X-Forwarded-For) and the management networks.
   You can do this later. When a pool is saved with an IP target outside the approved networks, **Upstreams** flags it at once. For people allowed to edit networks, it also links to this page with the exact `/32` (or `/128`) filled in. Nothing is saved until you press **Save**. Addresses that can never be an upstream (metadata, link-local, management, unroutable) are flagged without an approve link.
   Until the first revision is published, **Overview** shows a five-step checklist (networks → pool → route → publish → test request). Each step is ticked from real state, and the proxy shows *waiting for first publish* instead of a failure.
6. The gateway starts in `development`. When it is ready for production, propose **production activation** from the same page. A second administrator must approve it, and from then on every publish and rollback requires independent approval.

## 2a. Reaching RustGate from other computers

Compose publishes every port on `127.0.0.1` only (D-026).

- **Console (8088):** stays on loopback. It has no built-in TLS, and the session cookie is not marked Secure in the default Compose settings, so serving it on a network would send passwords in clear text. Use an SSH tunnel from the other computer: `ssh -N -L 8088:127.0.0.1:8088 <user>@<address>`, then http://localhost:8088. To serve the console on a network properly, put a TLS-terminating reverse proxy in front of it and set `RUSTGATE_COOKIE_SECURE=true`.
- **Websites on a LAN:** `./install.sh --lan <address>` (or `--lan auto`) adds `deploy/compose.lan.yaml`, which also publishes the proxy's HTTP and HTTPS ports on that one address. The address is saved as `RUSTGATE_LAN_IP` in `deploy/.env` and reused until `./install.sh --no-lan`. The installer accepts only a private IPv4 address that belongs to this machine; `auto` picks the machine's only private address and ignores Docker and VM bridges. By hand: `RUSTGATE_LAN_IP=<address> docker compose -f deploy/compose.yaml -f deploy/compose.lan.yaml up -d`. Running `docker compose -f deploy/compose.yaml up -d` alone removes the LAN ports again.
- **Name resolution:** RustGate routes by host name, so on the visiting computer each website's domain must resolve to the LAN address (local DNS, or the hosts file: `192.168.1.50 shop.example.com`).
- **Firewalls:** Docker-published ports bypass host firewalls such as `ufw`. Anyone who can reach the address can reach the two proxy ports. Don't forward them from your router unless you mean to publish the sites.
- **Not on the LAN:** the proxy admin API, the database and the agent listener are never published. Automatic HTTPS needs public port 80, so on a LAN-only address upload a certificate or add HTTPS later. A public server uses `deploy/compose.lab.yaml` instead (`docs/lab-testing.md`).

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

## 4a. Importing an nginx configuration

**Import nginx** in the console (or `POST /api/v1/imports/nginx/analyze` and `/apply`) turns an existing nginx reverse-proxy file into RustGate drafts. It needs `save_route_draft` on the gateway (developer, operator or administrator).

1. Upload the file, or paste it. Up to 1 MiB; `include` lines are listed but not followed, so paste included files into the same text. A sample is in `tests/fixtures/nginx/site.conf`.
2. **Analyze** returns, without creating anything:
   - **Map: in → out**: one row per `server_name` × `location`. Each row shows the inbound request (scheme, ports, host, location), the RustGate route it becomes (host, prefix, strip prefix, WebSocket, Force HTTPS, certificate, policy) and the outbound pool (targets, upstream TLS, timeouts, body limit). Each row is **Ready**, **Review** (creates a draft, read the warnings) or **Can't import** (with the reason).
   - **SSL / TLS**: the nginx certificate and key paths, protocols, and whether an uploaded RustGate certificate covers the host. Certificate files are never read from the nginx host; upload them under **Certificates** and analyze again.
   - **Other settings**: every directive with what happens to it: *Migrated*, *Behaves differently*, *Handled by RustGate* or *Not migrated*, with the line number and the reason. Secret header values are redacted.
3. Tick the rows to import and choose **Create drafts**. The controller analyzes the same text again, checks that its digest matches what you reviewed (`import_changed` otherwise) and creates pools, policies and routes in one transaction. Names already used on the gateway get a `-2` suffix. Blocked rows and rows that clash with an existing route are refused.
4. Publish as usual (§4): create a revision, propose, approve, execute. Before publishing, approve the upstream networks the map warns about (**Settings → Gateway networks**).

Screenshots: `docs/images/nginx-import-map.png` (map), `docs/images/nginx-import-tls.png` (SSL/TLS) and `docs/images/nginx-import-other.png` (other settings), taken from a local stack with `tests/fixtures/nginx/site.conf`.

What maps, in short:

| nginx | RustGate |
|---|---|
| `server_name` × `location /p` (`^~` too) | route host + prefix `/p` (`= /p` becomes a prefix, with a warning) |
| `proxy_pass http://up/` under `location /p/` | pool targets from `upstream up`, **strip prefix** |
| `proxy_pass https://…`, `proxy_ssl_name` | pool upstream TLS and SNI |
| `listen 80` server that only `return 301 https://…` | **Force HTTPS** on the matching HTTPS routes (only once a certificate is attached) |
| `proxy_set_header Upgrade/Connection` | **WebSocket** |
| `proxy_connect_timeout`, `proxy_read_timeout`, `client_max_body_size` | pool timeouts and body limit (inherited from `http`/`server` as in nginx) |
| `allow`/`deny`, `limit_req` + `limit_req_zone` | policy allow/deny lists and rate/burst (nginx is first-match, RustGate is deny-wins: overlaps are flagged) |
| regex locations or `server_name`, wildcards, `$variables` in `proxy_pass`, path rewrites, `return`/`root`/`fastcgi_pass`, `backup` servers | not imported, with the reason shown |
| `auth_basic`, `auth_request`, `auth_jwt`, `ssl_verify_client on`/`optional` in effect (including inherited from `http`/`server`) | **Can't import**: RustGate can't enforce nginx authentication, and the route would be open. Protect the upstream, remove the directive (or set it `off`) and analyze again |

## 4b. Post-quantum TLS (ML-KEM-768)

Every TLS link uses the hybrid key exchange `X25519MLKEM768` (D-020).

| Link | Policy | Setting |
|---|---|---|
| Agent and collector → controller | PQ-only (TLS 1.3) | always |
| Controller → proxy admin API | PQ-only (TLS 1.3) | `https://` admin URL + `RUSTGATE_PROXY_ADMIN_CA_FILE` |
| Clients → proxy HTTPS | PQ-preferred, classical fallback | `RUSTGATE_PROXY_TLS_KX=pq-preferred` (default) or `pq-only` |
| Proxy → upstreams, health checks, pool probe, webhooks | PQ-preferred | always |

**Admin link.** `scripts/gen-secrets.sh` already creates `admin-ca.pem`, `admin-tls.pem` and `admin-tls.key` for Compose. For binaries:

```bash
scripts/gen-admin-tls.sh /etc/rustgate proxy.internal 10.0.5.10
```

Give the proxy `--admin-tls-cert`/`--admin-tls-key` (`RUSTGATE_PROXY_ADMIN_TLS_CERT`/`_KEY`). Give the controller `RUSTGATE_PROXY_ADMIN_URL=https://proxy.internal:9180` and `RUSTGATE_PROXY_ADMIN_CA_FILE=/etc/rustgate/admin-ca.pem`. The names must match the certificate. The controller refuses plain `http://` to a non-loopback proxy unless `RUSTGATE_ALLOW_PLAINTEXT_PROXY_ADMIN=true`.

To rotate, delete the three files, rerun the script, then restart the proxy and the controller. The files hold no state, so they need no backup.

**Public HTTPS.** The access log records `tls_group` for each request. Before switching to `pq-only`, check how many clients still fall back:

```bash
jq -r 'select(.target=="access") | .fields.tls_group' proxy.log | sort | uniq -c
```

`pq-only` refuses every client that does not offer ML-KEM, including all TLS 1.2 clients.

Certificates stay ECDSA/RSA. Only the key exchange is post-quantum.

## 4c. Websites: the guided setup

For people who know which path goes to which server but not proxies or pools (D-022). Open **Websites → Add a website**:

1. **Address**: the domain visitors type, such as `shop.example.com`. A pasted URL is cleaned up.
2. **HTTPS**: *Automatic* (when 4d is set up), *I have a certificate file* (certificate with chain, plus key), *Use a certificate already here*, or *Not now*. *Send all visitors to HTTPS* is on by default when there is a certificate.
3. **Where requests go**: one box per path. `/` means "everything not matched by a longer path". List one or more servers per path as `http://10.0.0.5:8080`, `https://api.internal` or `10.0.0.5:8080`. Tick *Remove the path before sending* when the server expects `/users` rather than `/api/users`.
4. **Review**, then **Save** (drafts only) or **Save and go live**.

The map beside the form shows what visitors will get. Problems appear under the field they concern, for example a server outside the approved networks. Administrators get an *Approve 10.0.0.5/32* button for addresses that may be approved; others are told to ask an administrator.

**Go live** on a development gateway publishes and waits for the result. On a production gateway it creates the publish change and stops: an independent approver approves it on the change page, then an operator executes it. Go live publishes every saved draft on the gateway, not only this website's.

**Edit on map** opens the drag-and-drop editor. Drag *New path* onto the domain box, *New server* onto a path box, or an existing server onto another path to move it. Click a box to change it in the side panel. If someone else changed the website meanwhile, saving is refused and the editor offers to reload. **Remove** deletes the website's route drafts; the website keeps serving until the next publish.

The language button switches these screens between English and ภาษาไทย.

## 4d. Automatic HTTPS (ACME / Let's Encrypt)

Off by default (D-023). To turn it on:

1. Make the proxy's HTTP listener reachable from the internet on **port 80** for every website domain, and point each domain's DNS at it. The CA connects to `http://<domain>/.well-known/acme-challenge/...`. The Compose file publishes the proxy on 127.0.0.1 only. Change the `ports` mapping (or put a port-80 forwarder in front) when you are ready to serve real traffic.
2. Set `RUSTGATE_ACME_DIRECTORY=letsencrypt-staging` on the controller and restart it. Staging certificates are not trusted by browsers but have generous limits, so you can test the whole path first. Switch to `letsencrypt` afterwards. A private CA works with an `https://` directory URL plus `RUSTGATE_ACME_CA_FILE`.
3. As an administrator, open **Settings → Automatic HTTPS**, enter a contact e-mail and accept the CA's terms.
4. In the wizard or the map editor, choose **Automatic** and press **Get certificate now**. The order usually takes under a minute. The controller logs and audits each step (`acme.order`); a failure shows a short reason, for example that the CA could not reach the gateway and port 80 should be checked.

Certificates renew automatically 30 days before expiry. A renewal is a new certificate version: the website shows *Changed* until the next **Go live**, the same as a manual rotation, and an expiry alert fires if it is not published in time. Let's Encrypt rate limits apply per domain; after a failure the worker waits 6 hours before retrying.

To test locally without the internet: `scripts/pebble-local.sh` (needs Go) builds Pebble and challtestsrv into `target/pebble`, and `RUSTGATE_REQUIRE_PEBBLE=1 cargo test -p rustgate-controller --test m8_acme` runs the full issue, serve and renew path against them.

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
4. Upgrade the agents and collectors. Builds from before D-020 offer no ML-KEM and are refused by the agent listener, so upgrade them in the same window.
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
| Controller exits with `plain HTTP to a non-loopback host` | Use `https://` and set `RUSTGATE_PROXY_ADMIN_CA_FILE` (section 4b) |
| Proxy log `admin TLS handshake refused` or `agent TLS handshake refused` | The peer offers no X25519MLKEM768, or trusts the wrong CA. Upgrade it, or check the CA file and the certificate names |
| Webhook deliveries `exhausted` | The host must be HTTPS and in `RUSTGATE_WEBHOOK_ALLOWLIST`. Use **Retry** after fixing it |
