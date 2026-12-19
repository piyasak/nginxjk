# Real-world lab testing

This runbook covers what CI and the development container can't prove: the Docker install, automatic HTTPS with Let's Encrypt, a live Docker Swarm, real browsers, performance and Falco. It has two stages:

| Stage | Where | Cost | Proves |
|---|---|---|---|
| 1 | GitHub Codespaces (`.devcontainer/`) | Free monthly allowance on personal accounts | `./install.sh`, the Docker images and the Compose stack; a single-node Swarm smoke test |
| 2 | A disposable cloud lab (4–6 small machines) | Billed per hour; delete it the same day or the next | Let's Encrypt, public HTTPS, a 3-manager Swarm with a real agent, browsers, performance, Falco |

**Status:** this runbook was written and checked offline. Its JSON, script syntax and the merged Compose configuration were validated. **None of the steps below have been run yet.** Record what you see in the results table at the end.

## Safety rules (both stages)

- Use machines and a cloud project **made for this test only**. Never point any step at a production server, a production Swarm or your own laptop's Docker.
- Use a **test domain or subdomain** (for example `lab.example.com`), never a domain that serves customers.
- Don't copy production secrets into the lab. `./install.sh` creates fresh ones.
- Never open the Docker API port (2375/2376) to the internet. Stage 2 reaches Docker through SSH only.
- Keep the console private: it has no built-in TLS. Reach it through Codespaces' private port forwarding or an SSH tunnel.
- Try Let's Encrypt **staging** before production. Production has rate limits (for example, a few duplicate certificates per week for the same names).
- Delete everything at the end (step 2.9).

---

## Stage 1: GitHub Codespaces

### 1.1 Create the codespace

1. On GitHub, open the repository → **Code** → **Codespaces** → **⋯** → **New with options**.
2. Branch: `main`. Machine type: **4-core** (the setup asks for 4 cores, 16 GB RAM and 32 GB disk).
3. Wait for the setup to finish (`.devcontainer/post-create.sh`). It installs the same packages as CI: cmake, clang, PostgreSQL 16, Node 22 dependencies and Chromium. It ends with "RustGate codespace is ready".

The codespace has its **own private Docker daemon** (Docker-in-Docker). Nothing in it can reach another Docker host. Stop the codespace when you pause; GitHub stops idle codespaces after 30 minutes by default and bills storage while it exists.

### 1.2 Baseline (optional, same as CI)

```bash
make test
```

```bash
make e2e
```

### 1.3 Install with Docker: demo first

```bash
./install.sh --demo
```

The first run builds three images and takes a while. When it finishes:

1. Open the **Ports** tab, find **8088 (RustGate console)** and open it in the browser. Leave its visibility **Private**.
2. Sign in as `admin` with the password from:

```bash
cat deploy/secrets/admin-password
```

3. **Websites → Add a website**: domain `shop.example.test`, HTTPS *Not now*, path `/` → server `172.30.10.11:8000` (the demo backend), then **Save and go live**. The demo gateway is a development gateway, so it goes live directly.
4. Check the proxy from the codespace terminal:

```bash
curl -s -H 'Host: shop.example.test' http://127.0.0.1:8080/
```

Expected: `fixture backend a`.

### 1.4 Install with Docker: pilot (real inputs only)

Remove the demo, including its data, then install the pilot stack:

```bash
docker compose -f deploy/compose.yaml --profile demo down -v
```

```bash
./install.sh
```

Check that:
- the console opens and the Overview checklist starts at 0 of 5;
- running `./install.sh` again keeps the administrator and data (it reports "an administrator already exists");
- `docker compose -f deploy/compose.yaml restart` brings everything back and the proxy keeps serving.

### 1.5 Single-node Swarm smoke test (optional)

This runs the opt-in live Swarm test against a throwaway Docker daemon **inside a container**, inside the codespace. It has one manager and no worker, so quorum loss and drain aren't tested here (stage 2 does that).

```bash
docker run -d --privileged --name rg-swarm-lab -e DOCKER_TLS_CERTDIR= -p 127.0.0.1:23750:2375 docker:dind
```

```bash
sleep 10 && docker exec rg-swarm-lab docker swarm init
```

```bash
docker exec rg-swarm-lab sh -c 'docker node update --label-add rustgate.test=disposable "$(docker node ls -q)"'
```

```bash
docker exec rg-swarm-lab docker service create --name rg-test --replicas 2 --label rustgate.test=true traefik/whoami
```

```bash
RUSTGATE_TEST_SWARM_HOST=tcp://127.0.0.1:23750 RUSTGATE_TEST_SWARM_CONFIRM=disposable make test-swarm
```

If a step says it can't connect, check `docker logs rg-swarm-lab`: the throwaway daemon needs a few seconds to start, and it listens without TLS only because `DOCKER_TLS_CERTDIR` is empty.

Expected: the test passes and prints `LIVE drain skipped: no worker labelled rustgate.test.drainable=true`. Remove the lab daemon afterwards:

```bash
docker rm -f rg-swarm-lab
```

### 1.6 Finish

Record the results (see the end of this page), then delete the codespace from **github.com/codespaces**.

---

## Stage 2: disposable cloud lab

Any provider with hourly billing works (for example Hetzner Cloud, DigitalOcean, Vultr, Akamai/Linode, AWS, Google Cloud, Azure). Use Ubuntu 24.04 on x86_64; the images are not built for Arm yet.

### 2.1 Machines and network

| Name | Size | Inbound from the internet | Role |
|---|---|---|---|
| `gw` | 4 vCPU / 8 GB / 60 GB disk | 22 from your IP only; **80 and 443 from anywhere** | RustGate (Compose) |
| `sw1`, `sw2`, `sw3` | 2 vCPU / 2–4 GB | 22 from your IP only | Swarm managers (three, so quorum is real); `sw1` runs the agent |
| `sw4` (optional) | 2 vCPU / 2 GB | 22 from your IP only | Swarm worker, for the drain test |
| `load` (optional) | 4 vCPU / 8 GB | 22 from your IP only | Load generator for the performance gate |

`gw` is sized for the performance gate and for building the images. A 2 vCPU machine works for everything else, just more slowly.

Put all machines on one **private network** and allow, on private addresses only:
- Swarm traffic between `sw*`: 2377/tcp, 7946/tcp and udp, 4789/udp;
- `sw1` → `gw` on 18443/tcp (agent mTLS);
- `gw` → `sw*` on 8081/tcp (the test service).

Set these rules in the **cloud firewall**. Ports published by Docker bypass host firewalls such as ufw.

**DNS:** create an A record `lab.example.com → <gw public IP>` with a short TTL (300 s). Optional: a CAA record allowing only `letsencrypt.org`.

Install Docker Engine with the Compose plugin on every machine, following Docker's official instructions for Ubuntu.

### 2.2 Install RustGate on `gw`

```bash
git clone https://github.com/piyasak/nginxjk.git rustgate && cd rustgate && ./install.sh
```

Then restart it with the lab overlay (`deploy/compose.lab.yaml`). This publishes the proxy on public ports 80 and 443 and the agent listener on the private address, and turns on Let's Encrypt **staging**:

```bash
export RUSTGATE_LAB_PRIVATE_IP=<gw private IP>
export RUSTGATE_ACME_DIRECTORY=letsencrypt-staging
docker compose -f deploy/compose.yaml -f deploy/compose.lab.yaml up -d
```

Running `./install.sh` again later starts the stack without the overlay; repeat the three lines above after it.

Open the console from your computer through an SSH tunnel, then browse to http://127.0.0.1:8088:

```bash
ssh -N -L 8088:127.0.0.1:8088 <user>@<gw public IP>
```

The administrator password is in `rustgate/deploy/secrets/admin-password` on `gw`.

### 2.3 Build the Swarm

On `sw1`:

```bash
docker swarm init --advertise-addr <sw1 private IP>
```

```bash
docker swarm join-token manager
```

Run the printed `docker swarm join …` command on `sw2` and `sw3`. If you have `sw4`, run `docker swarm join-token worker` on `sw1` and the printed command on `sw4`. Then, on `sw1`:

```bash
docker node update --label-add rustgate.test=disposable sw1
```

```bash
docker node update --label-add rustgate.test.drainable=true sw4
```

```bash
docker service create --name rg-test --replicas 3 --label rustgate.test=true --publish 8081:80 traefik/whoami
```

`traefik/whoami` answers with the name of the task that served the request, which makes load balancing visible.

### 2.4 A real website with Let's Encrypt staging

1. Console → **Settings → Automatic HTTPS**: it should say *Let's Encrypt (staging)*. Enter a contact e-mail, read the terms, tick the box and save.
2. **Websites → Add a website**:
   - Address: `lab.example.com`.
   - HTTPS: **Automatic** → **Get certificate now**. Wait for the "issued" message (usually under a minute).
   - Where requests go: `/` → `http://<sw1 private IP>:8081`. Press **Approve <ip>/32** when the network warning appears.
   - Review → **Save and go live**.
3. From your computer:

```bash
curl -sI http://lab.example.com/
```

Expected: `308` with `location: https://lab.example.com/`.

```bash
curl -sk https://lab.example.com/
```

Expected: whoami output. Repeat it a few times; `Hostname` changes between tasks.

```bash
openssl s_client -connect lab.example.com:443 -servername lab.example.com </dev/null 2>/dev/null | openssl x509 -noout -issuer -dates
```

Expected: an issuer containing `(STAGING)`.

If the order fails, the wizard shows a short reason. The usual causes are DNS not pointing at `gw` yet, or port 80 closed in the cloud firewall.

### 2.5 Switch to Let's Encrypt production

On `gw`:

```bash
export RUSTGATE_ACME_DIRECTORY=letsencrypt
docker compose -f deploy/compose.yaml -f deploy/compose.lab.yaml up -d
```

In the console, **Settings → Automatic HTTPS** asks for the terms again (the CA changed). Accept them, then open **Websites → lab.example.com → Edit on map**, click the domain box, choose **Automatic → Get certificate now**, and press **Save and go live**. Browsers now show a padlock without warnings.

Automatic renewal happens 30 days before expiry, so a short lab can't observe it; `m8_acme` covers renewal against a local Pebble CA.

### 2.6 Browsers and post-quantum key exchange

Open `https://lab.example.com` in current Chrome or Edge, Firefox and Safari, on a laptop and on a phone. In Chrome, DevTools → **Security** shows the key exchange; `X25519MLKEM768` means the hybrid post-quantum group was used. Then count what the proxy negotiated:

```bash
docker compose -f deploy/compose.yaml logs proxy | grep -o '"tls_group":"[^"]*"' | sort | uniq -c
```

### 2.7 A real agent on the Swarm

1. Console → **Swarm** → register a cluster `lab-swarm` (environment *development*). Under **Agents & enrollment**, create a token and copy the token and the controller CA.
2. On `gw`, build the agent image and copy it to `sw1`:

```bash
docker build --target agent -t rustgate/agent:local .
```

```bash
docker save rustgate/agent:local | ssh <user>@<sw1 public IP> docker load
```

3. On `sw1`, save the token and CA where the agent's user (uid 10001) can read them:

```bash
sudo install -d -m 700 -o 10001 -g 10001 /opt/rustgate-enroll
```

Write the token to `/opt/rustgate-enroll/token` and the CA to `/opt/rustgate-enroll/ca.pem`, then `sudo chown 10001:10001 /opt/rustgate-enroll/*`. Enroll:

```bash
docker run --rm -v /opt/rustgate-enroll:/enroll:ro -v rg-agent:/var/lib/rustgate-agent rustgate/agent:local \
  --controller https://<gw private IP>:18443 enroll --token-file /enroll/token --ca-file /enroll/ca.pem --name lab-agent
```

Run it (the agent needs the manager's Docker socket; that is its job, on this disposable manager only):

```bash
docker run -d --name rustgate-agent --restart unless-stopped \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock -v rg-agent:/var/lib/rustgate-agent rustgate/agent:local \
  --controller https://<gw private IP>:18443 run --docker-host unix:///var/run/docker.sock
```

Delete `/opt/rustgate-enroll/token` afterwards; it can't be reused.

4. In the console: **Swarm → Services** lists `rg-test` without the *simulated* label, and the nodes show 3 managers (plus the worker). Approve the three managers under **Approved manager nodes**. Scale `rg-test` to 4 through the change flow and check on `sw1` that `docker service ls` shows `4/4`. If you have `sw4`, drain it from the console and check `docker node ls`. Draining a manager must be refused.
5. Quorum check: stop Docker on `sw2` and `sw3` (`sudo systemctl stop docker`). The **Manager quorum** tile must stop showing healthy, and scale or drain proposals must be refused. Start them again afterwards and check that the tile recovers.

### 2.8 Automated live Swarm test, performance, Falco (optional)

**Live Swarm test** from your stage-1 codespace (or any machine with the repository built). First allow SSH to `sw1` from that machine's IP, then open a tunnel to `sw1`'s Docker socket (Docker stays unexposed) and run the test in a second terminal:

```bash
ssh -N -L 127.0.0.1:23750:/var/run/docker.sock <user>@<sw1 public IP>
```

```bash
RUSTGATE_TEST_SWARM_HOST=tcp://127.0.0.1:23750 RUSTGATE_TEST_SWARM_CONFIRM=disposable make test-swarm
```

**Performance gate** (PRD section 7: p95 overhead under 5 ms at 1,000 requests per second; see `docs/pilot-report.md`). From `load`, measure the backend directly and then through the proxy at the same rate, with a load generator such as `oha` or `wrk2`, and compare the p95 latencies. Run each measurement for at least 60 seconds.

**Falco:** install Falco on `sw1` following its official documentation, with JSON output written to `/var/log/falco/events.json`. Build the collector image (`docker build --target collector -t rustgate/collector:local .`), copy it as in 2.7, and enroll and run it as described in `docs/operations.md` §3. Trigger a test rule (for example, a shell in a container) and check **Security** for the alert.

### 2.9 Tear down

1. Delete all machines, volumes and the private network.
2. Delete the DNS records and the firewall rules, or the whole cloud project.
3. If you used Codespaces, delete the codespace.

---

## Results

Copy this table into `docs/STATUS.md` and fill it in. Move rows out of "Not verified in this environment" in `docs/test-matrix.md` only for the checks that passed, and mark them **live-lab**.

| Check | Stage | Date | Result | Notes |
|---|---|---|---|---|
| `./install.sh --demo`, website goes live, `curl` through the proxy | 1.3 | | | |
| `./install.sh` pilot, re-run keeps data, restart | 1.4 | | | |
| Single-node live Swarm test | 1.5 | | | |
| Let's Encrypt staging: certificate issued, 308, HTTPS served | 2.4 | | | |
| Let's Encrypt production: padlock without warnings | 2.5 | | | |
| Browsers: key exchange shown (Chrome/Edge, Firefox, Safari, phone) | 2.6 | | | |
| Proxy `tls_group` counts | 2.6 | | | |
| Real agent: enroll, inventory, scale, drain, manager drain refused | 2.7 | | | |
| Quorum loss refuses writes | 2.7 | | | |
| `make test-swarm` on the 3-manager Swarm | 2.8 | | | |
| Performance: p95 overhead at 1,000 req/s | 2.8 | | | |
| Falco event → alert | 2.8 | | | |
