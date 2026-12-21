# RustGate

Open source under the [Apache-2.0 license](LICENSE). Project page: https://piyasak.github.io/nginxjk/ (served from `site/` once GitHub Pages is enabled).

RustGate is a self-hosted gateway and operations console for a small Docker Swarm estate.
It has four parts:

- a Pingora reverse proxy, which serves the published routes
- a controller with a REST API, PostgreSQL storage and a Vue console
- a manager-side Swarm agent that connects over mutual TLS
- a Falco telemetry collector

**Websites** is the simple way in, for people who only know "this path goes to that server". A 4-step wizard (address → HTTPS → where requests go → review) draws the result as a live map (Visitors → domain → paths → servers), and **Edit on map** changes an existing site by drag and drop. HTTPS can be automatic (Let's Encrypt via ACME, off until configured), uploaded, or added later. One **Go live** button publishes on a development gateway and sends the change for approval on a production gateway. These screens switch between English and Thai. This is an addition beyond P0; see `docs/operations.md` §4c–4d and D-022/D-023.

![Websites wizard with the live map](docs/images/websites-wizard-map.png)

The console can also import an existing nginx reverse-proxy configuration (**Import nginx**). It shows each site and location mapped from inbound request to outbound pool, with SSL and other settings, and creates the result as drafts. This is an addition beyond P0; see `docs/operations.md` §4a.

Every TLS link uses the hybrid post-quantum key exchange **X25519MLKEM768** (ML-KEM-768 + X25519). Internal links (agents, collectors, controller → proxy admin API) accept nothing else. Public HTTPS prefers it and falls back to classical groups for older clients. See D-020 in `docs/decisions.md` and `docs/operations.md` §4b.

`RustGate-PRD.md` is the product contract (P0). `docs/STATUS.md` records progress and evidence. `docs/test-matrix.md` maps every requirement to its tests.

## Layout

| Path | Contents |
|---|---|
| `apps/controller` | REST API (`/api/v1`, OpenAPI in `docs/openapi.json`), console host, jobs, SOC pipeline, agent mTLS listener |
| `apps/proxy` | Pingora data plane with a private admin API for verified snapshot activation |
| `apps/agent` | Swarm agent: the real Docker adapter (explicit endpoint only) and a separate, always-simulated fixture adapter |
| `apps/collector` | Falco JSON follower with a bounded disk spool |
| `crates/domain` | Routing, policy, approvals, quorum/drain, redaction and RBAC rules (pure, unit-tested) |
| `crates/contracts`, `crates/rules`, `crates/storage` | Wire types, detection rules, PostgreSQL pool and migrations |
| `frontend` | Vue 3 + TypeScript console. API types are generated from the OpenAPI document |
| `migrations` | SQL migrations, applied automatically at controller start |
| `deploy`, `Dockerfile` | Compose deployment and multi-target image build |
| `scripts` | Local stack, demo seed, secrets, restore drill, opt-in live Swarm test |

## Prerequisites

- Rust stable (1.97 tested; `rust-toolchain.toml`), plus a C toolchain, cmake, pkg-config and libssl-dev for Pingora and aws-lc-rs (OpenSSL itself is vendored at build time)
- Node.js 22 LTS and npm
- PostgreSQL 16 server binaries (`initdb`, `pg_ctl`). `scripts/pg-local.sh` runs a disposable instance in `.data/pg` on 127.0.0.1:55432
- python3 and openssl, used by the scripts
- Docker with Compose v2, only for the `compose-*` targets. Nothing else connects to Docker.
- https://nickjanetakis.com/blog/install-the-latest-version-of-docker-compose-v2

Linux x86_64 is tested. macOS should work for local runs, but this has not been verified. Windows is not supported.

`make prereqs` checks that the tools are present.

## Install (one command)

You only need Docker with Compose v2 and openssl. You don't need Rust, Node or PostgreSQL on the machine.

```bash
git clone https://github.com/piyasak/nginxjk.git rustgate && cd rustgate && ./install.sh
```

`./install.sh` runs these steps:
1. It checks Docker and shows which Docker context it will use.
2. It creates the secrets in `deploy/secrets/`, including the post-quantum admin-link certificate.
3. It builds the images and starts the pilot stack from `deploy/compose.yaml`.
4. It waits for the controller.
5. It creates the first administrator with a random password, saved in `deploy/secrets/admin-password` (mode 0600).

When it finishes, it prints the console address (http://127.0.0.1:8088). Sign in and follow the checklist on the Overview page.

- `./install.sh --demo` gives a labelled demo instead, with fixture backends, a sample route and a simulated Swarm agent.
- `./install.sh --admin-user NAME` picks the administrator's username.
- `./install.sh --lan 192.168.1.50` (or `--lan auto`) also serves your websites to other computers on your local network, on that address. `./install.sh --no-lan` turns it off. The choice is remembered for later runs. See "Using RustGate from another computer" below.
- Run `./install.sh` again to update. It keeps data, secrets and users.
- To stop, run `docker compose -f deploy/compose.yaml --profile demo down`. Data is kept.

It never touches a Swarm, and nothing in the stack mounts the Docker socket.

### Using RustGate from another computer

Everything is published on `127.0.0.1` by default, so only the machine running RustGate can reach it.

- **The console** stays on that machine, because it has no HTTPS of its own. From another computer, open an SSH tunnel and leave it running (Windows 10/11 PowerShell, macOS and Linux all include `ssh`; the RustGate machine needs an SSH server, e.g. `sudo apt install openssh-server`):

  ```bash
  ssh -N -L 8088:127.0.0.1:8088 youruser@192.168.1.50
  ```

  Then open http://localhost:8088 on that computer. The installer prints this command with your details at the end.
- **Your websites** (the proxy) can be opened to your local network with `./install.sh --lan <this machine's LAN address>` or `--lan auto`. Visitors then use `http://<address>:8080` and `https://<address>:8443`. Each website's domain must point at that address on the visiting computer (your DNS, or a line in its hosts file). Only private addresses (10.x, 172.16–31.x, 192.168.x) are accepted, and only ones this machine has. Docker-published ports bypass host firewalls such as `ufw`. Automatic HTTPS (Let's Encrypt) can't work on a LAN-only address; upload a certificate or choose "later". For a public server, see `docs/lab-testing.md`.

## Quick start (development, without Docker)

```bash
make demo
```

`make demo` builds everything and starts a labelled demo stack without Docker, using PostgreSQL, the proxy, the controller and two fixture backends. It also seeds an admin, a draft route and a simulated Swarm agent. Then:

1. Open http://127.0.0.1:8088. The user is `admin`, and the password is in `.data/demo/admin-password`.
2. Publish the seeded route `demo.localhost` from the **Routes** page.
3. Request the route through the proxy:

```bash
curl -H 'Host: demo.localhost' http://127.0.0.1:18080/
```

For a pilot-profile stack with no fixtures, where you create the first administrator in the browser, run:

```bash
make dev
```

The manual Compose steps, which `./install.sh` performs for you:

```bash
make compose-up
```

```bash
docker compose -f deploy/compose.yaml exec -T controller rustgate-controller bootstrap-admin --username admin < my-password-file
```

The bootstrap endpoint accepts only loopback connections, so with Compose the first administrator is created from inside the controller container. `make compose-demo` adds the fixture backends and the fixture agent. Settings are described in `.env.example`.

## Make targets

| Target | What it does |
|---|---|
| `make test` | All Rust unit, API and integration tests against a disposable PostgreSQL (fails if the database is missing rather than skipping), the scaled quality gates and frontend unit tests |
| `make lint` | `cargo fmt --check`, `clippy -D warnings`, `vue-tsc`, eslint |
| `make e2e` | Playwright browser workflows against a fresh local stack on ports 28080–29180 |
| `make qg-full` | Section 7 quality gates at full PRD sizes (about 12 minutes) |
| `make restore-drill` | Backup, isolated restore, verification and rollback |
| `make check-openapi` | Fails when `docs/openapi.json` or the generated TypeScript types are stale |
| `make test-swarm` | Opt-in live Swarm test. It refuses to run unless it is pointed at a disposable lab cluster (see `scripts/test-swarm.sh`) |
| `make down` | Stops the local PostgreSQL |

CI (`.github/workflows/ci.yml`) runs lint, test, check-openapi, e2e and the restore drill with no secrets.

## Profiles

- **pilot**, the default: real inputs only. Simulated inventory and simulated events are rejected on every ingestion endpoint.
- **demo**: fixture inputs are accepted and labelled `simulated` in storage, in the API and in every console view. A banner marks the whole console as demo. Never expose a demo controller to production systems.

## Documentation

- `docs/operations.md`: operator guide, nginx import (§4a), post-quantum TLS (§4b), Websites (§4c), automatic HTTPS (§4d), configuration, migrations, backup and restore, upgrades
- `docs/threat-model.md`: assets, trust boundaries, threats and mitigations, residual risk
- `docs/test-matrix.md`: requirement → test, with live versus fixture evidence marked
- `docs/pilot-report.md`: section 7 measurements, the restore drill and known limitations
- `docs/decisions.md`: design decisions and assumptions
- `docs/user-journey.md` and `docs/user-journey.html`: first-time-use journey and UI map
- `docs/ux/first-run/`: first-run usability review with real screenshots of the local app, an annotated UI map (`index.html`) and prioritised findings (`README.md`)
- `docs/images/websites-*.png`: the Websites list, wizard, map editor and Thai screens
- `tests/fixtures/nginx/site.conf`: a sample nginx file to try the importer with
- `docs/lab-testing.md`: real-world testing in GitHub Codespaces (`.devcontainer/`) and a disposable cloud lab (`deploy/compose.lab.yaml`): Docker install, Let's Encrypt, live Swarm, browsers, performance, Falco
- `docs/STATUS.md`: milestone log and the commands that were run
- `docs/editions-and-pricing.md`: proposed free and paid editions, pricing hypotheses, licensing and rollout (a proposal; nothing decided or built)
- `site/` and `docs/landing-strategy.md`: the project landing page (English/Thai, no third-party requests), published to GitHub Pages by `.github/workflows/pages.yml`, and the reasoning behind its wording and donation approach

## Support the project

RustGate is free and stays free. Starring the repository helps others find it. You can also report problems, send pull requests, or run the lab runbook (`docs/lab-testing.md`) and share the results.

You can also buy the maintainer a coffee at https://www.buymeacoffee.com/JKWEBNGINX, from the project page or the repository's Sponsor button. The username is set in `site/app.js` (`CONFIG.buyMeACoffee`) and `.github/FUNDING.yml`. Donations are optional and do not buy support or features.

## License

Apache License 2.0. See [LICENSE](LICENSE).
