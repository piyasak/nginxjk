#!/usr/bin/env bash
# Install and start RustGate with one command (Docker Compose).
#
#   ./install.sh                 pilot stack (real inputs only), first administrator created
#   ./install.sh --demo          labelled demo stack with fixture backends and a fixture agent
#   ./install.sh --admin-user ops
#
# What it does, in order:
#   1. checks Docker, Docker Compose v2 and openssl, and shows which Docker it will use
#   2. creates local secrets in deploy/secrets/ (kept if they already exist)
#   3. builds the images and starts deploy/compose.yaml
#   4. waits until the controller is ready
#   5. creates the first administrator with a random password, saved to
#      deploy/secrets/admin-password (mode 0600), and prints where to sign in
#
# Running it again updates the stack and keeps data, secrets and users.
# Stop:      docker compose -f deploy/compose.yaml --profile demo down   (data kept)
# This script uses only the Docker you run it against. It never initializes or changes a
# Swarm, and nothing in the stack mounts the Docker socket.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_FILE="$ROOT/deploy/compose.yaml"
SECRETS="$ROOT/deploy/secrets"
PROFILE=pilot
ADMIN_USER=admin
WAIT_SECS="${RUSTGATE_INSTALL_WAIT_SECS:-600}"

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; }
while [ $# -gt 0 ]; do
  case "$1" in
    --demo) PROFILE=demo ;;
    --admin-user) [ $# -ge 2 ] || { echo "--admin-user needs a name" >&2; exit 2; }; ADMIN_USER="$2"; shift ;;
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
  if [ "$PROFILE" = demo ]; then
    RUSTGATE_PROFILE=demo docker compose -f "$COMPOSE_FILE" --profile demo "$@"
  else
    docker compose -f "$COMPOSE_FILE" "$@"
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
