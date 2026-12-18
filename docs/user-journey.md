# First-time use: user journey and UI map

This document traces how a new team takes RustGate from an empty install to its first route serving real traffic. It also covers the optional next steps: production activation, Swarm and security monitoring. Every screen, button and rule named here exists in the console under `frontend/src/views` and is enforced by the controller. The Playwright workflows in `frontend/e2e/workflows.spec.ts` follow the same path. GitHub renders the Mermaid diagrams below; a visual version is published separately.

## Who is involved

| Persona | Role to grant | What they do on day one |
|---|---|---|
| Platform admin (first user) | administrator, global | Bootstraps, creates accounts, approves networks, publishes the first route |
| Second administrator | administrator, global | Approves production activation. One person can't approve their own change |
| Operator | operator | Publishes, approves and executes ordinary changes, scales services, rotates certificates |
| Developer | developer | Drafts routes and pools, simulates requests, probes pools; can't publish |
| Security analyst | analyst | Watches alerts, works incidents, reads the audit log |
| Viewer | viewer | Read-only health and inventory |

## Journey at a glance

| # | Stage | Screen | Goal | Guardrail the user meets | Done when |
|---|---|---|---|---|---|
| 0 | Install | Terminal | Start the stack | `make demo` uses simulated fixtures and a demo banner. `make dev` or Compose for real use | Console answers on `127.0.0.1:8088` |
| 1 | Bootstrap | Login | Create the first administrator | Form shown only while no admin exists, accepted only from the controller host, password of 12+ characters | Signed in automatically and taken to Overview |
| 2 | Orient | Overview | Understand the empty state | Gateway card shows `development · rev 0`; "No routes yet", "No clusters enrolled" | User knows what to do next |
| 3 | Team | Settings → Users & roles | Create accounts and grants | Roles can be scoped to a cluster, gateway or service; account management is global-admin only | Teammates can sign in |
| 4 | Networks | Settings → Gateway networks | Approve upstream networks (CIDR) | A pool target outside an approved network fails revision validation | Networks saved (If-Match version check) |
| 5 | Upstream | Upstreams | Create a pool and probe it | The probe result is labelled with how it was verified | Pool draft saved and targets reachable |
| 6 | Route | Routes | Draft a route and simulate a request | Simulation shows the matched route and pool without sending traffic | Simulation picks the expected pool |
| 7 | Publish | Routes → Change detail | Create a revision, propose publish, execute | In `development` no second approver is needed. An invalid revision can't be proposed | Job `succeeded`; Overview shows rev 1 |
| 8 | Verify | Overview | See live traffic and health | Health and 15-minute request counts come from the proxy, not fixtures | Route healthy; requests counted |
| 9 | Go live | Settings → Gateway → Change detail | Propose production activation | Needs `manage_system`, so an operator can't approve; a second admin approves the change digest within 15 minutes | Gateway shows `production` |
| 10 | Swarm (optional) | Swarm | Register a cluster and enroll an agent | Single-use token plus the CA, shown once; mTLS; simulated clusters badged | Inventory `fresh`; services listed |
| 11 | Security (optional) | Security, Incidents, Settings → Notifications | Connect collectors, handle the first alert | Webhooks HTTPS and allowlisted; signing secret shown once; reason required to resolve | Alert acknowledged and incident closed |
| 12 | Accountability | Settings → Audit log | Check who did what | Denied actions are recorded too | Entries visible with filters |

```mermaid
journey
  title First-time administrator: install to first published route
  section Set up
    Start stack (make demo/dev): 3: Admin
    Bootstrap first admin on controller host: 4: Admin
    Read empty Overview: 3: Admin
  section Prepare
    Create users and grants: 4: Admin
    Approve upstream networks: 2: Admin
    Create pool and probe: 4: Admin, Developer
  section Ship
    Draft route and simulate: 5: Developer
    Create revision and propose publish: 4: Operator
    Execute and watch job: 5: Operator
    See traffic on Overview: 5: Admin, Operator
  section Harden
    Propose production activation: 3: Admin
    Independent approval by second admin: 3: Second admin
    Enroll Swarm agent: 3: Admin
    First alert to closed incident: 4: Analyst
```

Scores are friction estimates (5 = smooth), not measurements. Step 4, approving networks, scores lowest: it is easy to miss, and the failure only shows up later, as a validation error on the revision. Moments of friction are listed below.

## Step by step

### 0. Install
- Demo, with no Docker: `make demo`, then open `http://127.0.0.1:8088`. The screen shows a banner reading "DEMO PROFILE — simulated inputs are enabled and labelled".
- Real pilot: `scripts/gen-secrets.sh`, then `make compose-up`. Inside a container, run `docker compose exec controller rustgate-controller bootstrap-admin --username <name>` for step 1.

### 1. Bootstrap (Login screen)
- With no administrator, the Login screen swaps the sign-in form for **Create administrator**: username (`[a-z0-9._-]{3,64}`), display name, password (12+).
- The request is accepted only from loopback on the controller host. A remote browser gets an error, and the form never reappears after success.
- On success the console signs in and redirects to **Overview**.

### 2. Overview (empty state)
- Tiles: gateway card (`Gateway <name> · development`, `rev 0`, proxy and sync badges), open alerts, open incidents, pending changes, and certificates expiring within 30 days.
- Empty tables say "No routes yet." and "No clusters enrolled." Topology appears only once there is something to draw.

### 3. Team (Settings → Users & roles)
- **New user** form, then **Add** a grant per row: role plus scope (global, cluster, gateway, service). **revoke** removes a grant and **Disable** blocks sign-in.
- Create the second administrator now. Production activation in step 9 needs them.

### 4. Networks (Settings → Gateway networks)
- Enter approved upstream CIDRs, one per line (for example `10.20.0.0/16`, or `127.0.0.0/8` for local fixtures), then **Save**.
- Without this, any private or loopback target in a pool makes the revision invalid: "destination … is private and not in an approved network".

### 5. Upstream (Upstreams)
- **New pool**: static targets, or a Swarm service once a cluster exists. **Save pool draft**, then **Probe** shows reachability with a verification label.

### 6. Route (Routes)
- **New route draft**: host, path prefix, pool, plus an optional policy and certificate, and toggles for Strip prefix, WebSocket, Force HTTPS and Enabled. **Create draft** saves it.
- **Simulate a request** with a host, path, method, source IP, X-Forwarded-For and scheme to see which route and pool would answer. No traffic is sent.
- Rows offer **Edit**, **Duplicate** and **Archive**.

### 7. Publish (Routes → Change detail)
- **Create revision from drafts** compiles and validates. Only a `valid` revision shows **Propose publish**.
- Proposing opens **Change detail**: summary, status badge, redacted diff, approvals, and the job.
- In `development`: **Execute**, then the job runs and moves to `succeeded`. Re-clicking reuses the same idempotency key, so the change doesn't run twice.

### 8. Verify (Overview)
- The route row shows `published: yes`, healthy targets, 15-minute requests, 5xx count and p95, all from the proxy.

### 9. Go live (Settings → Gateway networks → Change detail)
- **Propose production activation** creates an `activate` change.
- The proposer can't approve their own change, and an operator sees no **Approve digest** button. The second administrator signs in and approves within 15 minutes, then executes.
- From then on, every publish to this gateway needs an independent approval bound to the change digest.

### 10. Swarm (optional)
- **Register** a cluster. In demo, a "simulated fixture" checkbox is available and the result is badged.
- **Agents & enrollment**: **Create single-use token** shows the token and CA once. **Approve manager** pins manager nodes, and **Revoke** cuts an agent off immediately.
- The **Services** tab offers **Propose scale**, **Propose image update**, rollback and **Create draft route**. The **Nodes** tab offers a drain preview, then a drain proposal. Inventory older than 90 s is shown as stale, and writes are blocked until it is fresh again.

### 11. Security (optional)
- **Security**: metric tiles; tabs for Alerts, Event search (UTC), Rules and Sources. On an alert: **Acknowledge**, **Close**, suppress notifications, or **Open incident**.
- **Incident detail**: **Move to …** buttons follow new → triaged → investigating → resolved → closed. Resolving or closing from triage requires a reason. Notes are redacted, and history is append-only.
- **Settings → Notifications**: **Add webhook** (HTTPS and allowlisted). The signing secret is shown once. **Retry** appears on failed deliveries.

### 12. Accountability (Settings → Audit log)
- Filter by result (allowed or denied) and by resource. **Load more** pages through entries with a cursor.

## UI map

```mermaid
flowchart LR
  login["/login<br/>Sign in · Create administrator (first run)"]
  login -->|session| shell

  subgraph shell[Console shell: sidebar shows only permitted items]
    overview["/ Overview<br/>gateway · alerts · incidents · changes · certs<br/>routes table · clusters · topology"]
    routes["/routes Routes<br/>draft · simulate · revision · propose publish"]
    upstreams["/upstreams Upstreams<br/>pools · probe"]
    certs["/certificates Certificates<br/>upload · rotate · days left"]
    changes["/changes Changes<br/>status filter · revisions · rollback"]
    swarm["/swarm Swarm<br/>register · Services | Nodes | Agents & enrollment"]
    security["/security Security<br/>Alerts | Event search | Rules | Sources"]
    incidents["/incidents Incidents<br/>list · open incident"]
    settings["/settings Settings<br/>Users & roles | Gateway networks | Notifications | Audit log"]
  end

  changeDetail["/changes/:id Change detail<br/>diff · Approve digest · Execute · job"]
  incidentDetail["/incidents/:id Incident detail<br/>Move to … · notes · history"]

  routes -->|Propose publish| changeDetail
  changes -->|open / rollback| changeDetail
  swarm -->|scale · image · drain · activate node| changeDetail
  settings -->|Propose production activation| changeDetail
  swarm -->|Create draft route| routes
  upstreams -.->|pool used by| routes
  security -->|Open incident| incidentDetail
  incidents --> incidentDetail
```

### Who sees what

The sidebar hides items the user lacks permission for, and the server denies the request anyway (with an audit record) if someone calls the API directly.

| Nav item | Shown when user has | Viewer | Developer | Operator | Analyst | Administrator |
|---|---|:-:|:-:|:-:|:-:|:-:|
| Overview | signed in | ✓ | ✓ | ✓ | ✓ | ✓ |
| Routes, Upstreams, Certificates | `view_routes` | | ✓ | ✓ | | ✓ |
| Changes | `view_routes` or `view_inventory` | ✓ | ✓ | ✓ | ✓ | ✓ |
| Swarm | `view_inventory` | ✓ | ✓ | ✓ | ✓ | ✓ |
| Swarm → Agents & enrollment | `enroll_agents` | | | | | ✓ |
| Security | `read_events` | | | | ✓ | ✓ |
| Incidents | `view_incidents` | | | ✓ | ✓ | ✓ |
| Settings | `manage_accounts`, `manage_system` or `view_audit` | | | | ✓ (Audit log only) | ✓ |

Within a screen, actions depend on permissions as well:
- **Developers** see draft, simulate and probe, but no **Propose publish**.
- **Operators** can approve and execute ordinary changes, but not production activation.
- **Analysts** can work incidents but can't scale services.

## Friction points and how the UI handles them

| Moment | Risk | What the console does today | Gap |
|---|---|---|---|
| First run on a remote host | Bootstrap rejected from a remote browser | Error shown; the `bootstrap-admin` CLI covers containers | No in-page hint naming the CLI |
| Forgetting step 4 | Revision invalid for reasons that seem unrelated | Validation names the destination and says a network must be approved | No checklist nudging toward Gateway networks |
| Approval window | Approval expires after 15 minutes | Status shows `expired`; propose again | No countdown on Change detail |
| Demo vs real data | Mistaking fixtures for live data | Demo banner on every screen; SIMULATED badges | none |
| Stale Swarm inventory | Acting on old state | Freshness badge; writes rejected with `inventory_stale` | none |
| One-time secrets | Token or webhook secret lost | Shown once with a clear notice | Copy button not provided |

Suggested follow-ups: a first-run checklist card on Overview (team, networks, pool, route, publish, activate), a link from the bootstrap error to the CLI, an approval countdown, and copy buttons for one-time secrets. They are listed under "Next tasks" in `docs/STATUS.md`.
