#!/usr/bin/env bash
# Install and start RustGate with one command (Docker Compose).
#
#   ./install.sh                 pilot stack (real inputs only), first administrator created
#   ./install.sh --demo          labelled demo stack with fixture backends and a fixture agent
#   ./install.sh --admin-user ops
#   ./install.sh --lan 192.168.1.50   also serve websites to your local network on that address
#   ./install.sh --lan auto          the same, using this machine's only LAN address
#   ./install.sh --no-lan            back to this machine only (the default)
#
# What it does, in order:
#   1. checks Docker, Docker Compose v2 and openssl, and shows which Docker it will use
#   2. creates local secrets in deploy/secrets/ (kept if they already exist)
#   3. builds the images and starts deploy/compose.yaml
#   4. waits until the controller is ready
#   5. creates the first administrator with a random password, saved to
#      deploy/secrets/admin-password (mode 0600), and prints where to sign in
#
# Running it again updates the stack and keeps data, secrets and users. The --lan choice is
# saved in deploy/.env (RUSTGATE_LAN_IP) and kept until --no-lan. The console never leaves
# 127.0.0.1; from another computer use the SSH tunnel printed at the end.
# Stop:      docker compose -f deploy/compose.yaml --profile demo down   (data kept)
# This script uses only the Docker you run it against. It never initializes or changes a
# Swarm, and nothing in the stack mounts the Docker socket.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_FILE="$ROOT/deploy/compose.yaml"
SECRETS="$ROOT/deploy/secrets"
PROFILE=pilot
ADMIN_USER=admin
LAN_ARG=""   # an address, "auto", "off" (--no-lan) or empty (keep the saved choice)
ENV_FILE="$ROOT/deploy/.env"
WAIT_SECS="${RUSTGATE_INSTALL_WAIT_SECS:-600}"

usage() { sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'; }
while [ $# -gt 0 ]; do
  case "$1" in
    --demo) PROFILE=demo ;;
    --admin-user) [ $# -ge 2 ] || { echo "--admin-user needs a name" >&2; exit 2; }; ADMIN_USER="$2"; shift ;;
    --lan) [ $# -ge 2 ] || { echo "--lan needs this machine's LAN address, or 'auto'" >&2; exit 2; }; LAN_ARG="$2"; shift ;;
    --no-lan) LAN_ARG=off ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1 (see ./install.sh --help)" >&2; exit 2 ;;
  esac
  shift
done
if ! [[ "$ADMIN_USER" =~ ^[a-z0-9._-]{3,64}$ ]]; then
  echo "--admin-user must be 3-64 characters of a-z, 0-9, '.', '_' or '-'" >&2
  exit 2
fi

step() { printf '\n==> %s\n' "$*"; }
fail() { printf '\nerror: %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- 1. prerequisites
step "Checking prerequisites"
command -v docker >/dev/null || fail "Docker is not installed. Install Docker Engine or Docker Desktop: https://docs.docker.com/get-docker/"
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is missing ('docker compose'). Install the compose plugin."
command -v openssl >/dev/null || fail "openssl is needed to create the secrets. Install it with your package manager."
docker info >/dev/null 2>&1 || fail "Docker is installed but not reachable. Start Docker (or check your permissions) and run ./install.sh again."
echo "Docker context: $(docker context show 2>/dev/null || echo default)  ($(docker compose version --short 2>/dev/null || echo compose v2))"

compose() {
  local files=(-f "$COMPOSE_FILE")
  [ -z "$LAN_IP" ] || files+=(-f "$ROOT/deploy/compose.lan.yaml")
  if [ "$PROFILE" = demo ]; then
    RUSTGATE_LAN_IP="$LAN_IP" RUSTGATE_PROFILE=demo docker compose "${files[@]}" --profile demo "$@"
  else
    RUSTGATE_LAN_IP="$LAN_IP" docker compose "${files[@]}" "$@"
  fi
}
# Ports as Compose will publish them (deploy/.env or the environment override the defaults).
env_port() {
  local v="${!1:-}"
  if [ -z "$v" ] && [ -f "$ROOT/deploy/.env" ]; then v="$(sed -n "s/^$1=//p" "$ROOT/deploy/.env" | tail -n 1)"; fi
  echo "${v:-$2}"
}
CONSOLE_PORT="$(env_port RUSTGATE_CONSOLE_PORT 8088)"
HTTP_PORT="$(env_port RUSTGATE_HTTP_PORT 8080)"
HTTPS_PORT="$(env_port RUSTGATE_HTTPS_PORT 8443)"

# ---------------------------------------------------------------- LAN address (optional)
# IPv4 addresses on this machine's own network interfaces, skipping Docker and VM bridges.
host_ipv4s() {
  if command -v ip >/dev/null 2>&1; then
    ip -4 -o addr show scope global 2>/dev/null |
      awk '$2 !~ /^(docker|br-|veth|virbr|cni|flannel|cali|vxlan)/ {split($4, a, "/"); print a[1]}'
  elif command -v hostname >/dev/null 2>&1; then
    hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+([.][0-9]+){3}$' || true
  fi
}
is_private_ipv4() {
  local a b c d
  [[ "$1" =~ ^([0-9]{1,3})[.]([0-9]{1,3})[.]([0-9]{1,3})[.]([0-9]{1,3})$ ]] || return 1
  a=$((10#${BASH_REMATCH[1]})) b=$((10#${BASH_REMATCH[2]})) c=$((10#${BASH_REMATCH[3]})) d=$((10#${BASH_REMATCH[4]}))
  [ "$a" -le 255 ] && [ "$b" -le 255 ] && [ "$c" -le 255 ] && [ "$d" -le 255 ] || return 1
  [ "$a" = 10 ] || { [ "$a" = 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ]; } || { [ "$a" = 192 ] && [ "$b" = 168 ]; }
}
private_host_ipv4s() { host_ipv4s | while read -r ip; do if is_private_ipv4 "$ip"; then echo "$ip"; fi; done; }
saved_lan_ip() { if [ -f "$ENV_FILE" ]; then sed -n 's/^RUSTGATE_LAN_IP=//p' "$ENV_FILE" | tail -n 1; fi; }
save_lan_ip() {  # rewrite deploy/.env without RUSTGATE_LAN_IP lines, then add the new value
  local tmp="$ENV_FILE.tmp.$$"
  { if [ -f "$ENV_FILE" ]; then grep -v '^RUSTGATE_LAN_IP=' "$ENV_FILE" || true; fi
    if [ -n "$1" ]; then echo "RUSTGATE_LAN_IP=$1"; fi; } > "$tmp"
  mv "$tmp" "$ENV_FILE"
}

case "$LAN_ARG" in
  off) LAN_IP="" ;;
  "") LAN_IP="${RUSTGATE_LAN_IP:-$(saved_lan_ip)}" ;;
  auto)
    mapfile -t found < <(private_host_ipv4s)
    case "${#found[@]}" in
      1) LAN_IP="${found[0]}"; echo "Using this machine's LAN address: $LAN_IP" ;;
      0) fail "no private LAN address found on this machine. Pass it explicitly: ./install.sh --lan <address>" ;;
      *) fail "this machine has several LAN addresses (${found[*]}). Choose one: ./install.sh --lan <address>" ;;
    esac ;;
  *) LAN_IP="$LAN_ARG" ;;
esac
if [ -n "$LAN_IP" ]; then
  is_private_ipv4 "$LAN_IP" || fail "--lan accepts a private IPv4 address only (10.x.x.x, 172.16-31.x.x or 192.168.x.x), got '$LAN_IP'. For a public server see docs/lab-testing.md."
  mapfile -t mine < <(host_ipv4s)
  if [ "${#mine[@]}" -gt 0 ]; then
    printf '%s\n' "${mine[@]}" | grep -qxF "$LAN_IP" || fail "$LAN_IP is not an address of this machine. Its addresses: ${mine[*]}"
  else
    echo "note: could not list this machine's addresses to check $LAN_IP"
  fi
  echo "LAN: websites will also be served on $LAN_IP (the console stays on this machine)"
fi
if [ -n "$LAN_ARG" ]; then save_lan_ip "$LAN_IP"; fi

# ---------------------------------------------------------------- 2. secrets
step "Creating secrets in deploy/secrets (existing ones are kept)"
"$ROOT/scripts/gen-secrets.sh"

# ---------------------------------------------------------------- 3. build and start
step "Building images and starting the $PROFILE stack (the first build takes several minutes)"
compose up -d --build

# ---------------------------------------------------------------- 4. wait for the controller
step "Waiting for the controller to become ready"
deadline=$((SECONDS + WAIT_SECS))
until compose exec -T controller rustgate-controller healthcheck 127.0.0.1:8088 >/dev/null 2>&1; do
  if [ "$SECONDS" -ge "$deadline" ]; then
    compose ps >&2 || true
    fail "the controller was not ready after ${WAIT_SECS}s. See: docker compose -f deploy/compose.yaml logs controller"
  fi
  sleep 3
done
echo "controller is ready"

# ---------------------------------------------------------------- 5. first administrator
PW_FILE="$SECRETS/admin-password"
if [ "$PROFILE" = demo ]; then
  step "Waiting for the demo seed (administrator, sample route, fixture agent)"
  PW_FILE="$SECRETS/demo-admin-password"
  ADMIN_USER=admin
  until state="$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$(compose ps -a -q demo-seed)" 2>/dev/null)" && [ "${state%% *}" = exited ]; do
    [ "$SECONDS" -lt "$deadline" ] || fail "the demo seed did not finish. See: docker compose -f deploy/compose.yaml --profile demo logs demo-seed"
    sleep 2
  done
  [ "${state##* }" = 0 ] || echo "note: demo seed exited with ${state##* } (it skips seeding when the stack was already set up)"
  if [ ! -s "$PW_FILE" ]; then
    ( umask 077; compose cp demo-seed:/seed/admin-password "$PW_FILE" >/dev/null 2>&1 ) || true
    [ -s "$PW_FILE" ] && chmod 600 "$PW_FILE"
  fi
  ADMIN_NOTE="saved in deploy/secrets/demo-admin-password (show it: cat deploy/secrets/demo-admin-password)"
  [ -s "$PW_FILE" ] || ADMIN_NOTE="(already set up earlier; use the password you saved then)"
elif [ -s "$PW_FILE" ]; then
  step "Administrator already created by an earlier run"
  ADMIN_USER="$(sed -n 's/^# username: //p' "$PW_FILE.info" 2>/dev/null || echo "$ADMIN_USER")"
  ADMIN_NOTE="saved in deploy/secrets/admin-password (show it: cat deploy/secrets/admin-password)"
else
  step "Creating the first administrator '$ADMIN_USER'"
  ( umask 077; openssl rand -base64 33 | tr -d '/+=\n' | cut -c1-32 > "$PW_FILE.tmp" )
  # The bootstrap endpoint accepts loopback only, so it is called from inside the container.
  if out="$(compose exec -T controller rustgate-controller bootstrap-admin --username "$ADMIN_USER" < "$PW_FILE.tmp" 2>&1)"; then
    mv "$PW_FILE.tmp" "$PW_FILE"
    ( umask 077; echo "# username: $ADMIN_USER" > "$PW_FILE.info" )
    ADMIN_NOTE="saved in deploy/secrets/admin-password (show it: cat deploy/secrets/admin-password)"
  else
    rm -f "$PW_FILE.tmp"
    case "$out" in
      *bootstrap_disabled*) ADMIN_NOTE="(an administrator already exists; sign in with that account)"; ADMIN_USER="(existing)" ;;
      *) fail "creating the administrator failed: $out" ;;
    esac
  fi
fi

# ---------------------------------------------------------------- done
cat <<EOF

RustGate is running ($PROFILE profile).

  Console    http://127.0.0.1:$CONSOLE_PORT
  Username   $ADMIN_USER
  Password   $ADMIN_NOTE
  Proxy      http://127.0.0.1:$HTTP_PORT  and  https://127.0.0.1:$HTTPS_PORT
EOF
if [ -n "$LAN_IP" ]; then
  cat <<EOF
  LAN        http://$LAN_IP:$HTTP_PORT  and  https://$LAN_IP:$HTTPS_PORT  (websites only; ./install.sh --no-lan turns it off)
             On other computers, point each website's domain at $LAN_IP (DNS or the hosts file).
EOF
fi
TUNNEL_USER="${SUDO_USER:-$(id -un)}"
TUNNEL_HOST="${LAN_IP:-<address-of-this-machine>}"
cat <<EOF

The console is only on this machine. From another computer, open an SSH tunnel there:
  ssh -N -L $CONSOLE_PORT:127.0.0.1:$CONSOLE_PORT $TUNNEL_USER@$TUNNEL_HOST
then browse to http://localhost:$CONSOLE_PORT on that computer.

Sign in, then follow the checklist on the Overview page to publish your first route.
Keep deploy/secrets/ safe and back up master.key with the database (docs/operations.md §6).

  Update     ./install.sh            (keeps data, secrets and users)
  Logs       docker compose -f deploy/compose.yaml logs -f
  Stop       docker compose -f deploy/compose.yaml --profile demo down   (data kept)
EOF
if [ "$PROFILE" = demo ]; then
  echo
  echo "DEMO PROFILE: simulated inputs are enabled and labelled. Never connect it to production systems."
fi
