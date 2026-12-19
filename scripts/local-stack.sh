#!/usr/bin/env bash
# Run the whole RustGate stack locally from built binaries: disposable PostgreSQL,
# two fixture HTTP backends, the Pingora proxy and the controller (serving the console).
# Nothing here touches Docker or any external environment.
#
# Usage: scripts/local-stack.sh [--fresh] [--profile demo|pilot] [--seed]
#   --fresh    drop and recreate the stack database and state directory first
#   --profile  controller profile (default: demo)
#   --seed     demo only: bootstrap an admin, register a simulated cluster and start a
#              fixture agent (password written to $STACK_DIR/admin-password, mode 0600)
# Ports are configurable with RUSTGATE_STACK_* variables (see below). Ctrl-C stops all.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${RUSTGATE_BIN_DIR:-$ROOT/target/debug}"
STACK_DIR="${RUSTGATE_STACK_DIR:-$ROOT/.data/stack}"
DB_NAME="${RUSTGATE_STACK_DB:-rustgate_stack}"
CONSOLE="${RUSTGATE_STACK_CONSOLE:-127.0.0.1:8088}"
AGENT="${RUSTGATE_STACK_AGENT:-127.0.0.1:18443}"
PROXY_HTTP="${RUSTGATE_STACK_PROXY_HTTP:-127.0.0.1:18080}"
PROXY_ADMIN="${RUSTGATE_STACK_PROXY_ADMIN:-127.0.0.1:19180}"
BACKEND_A="${RUSTGATE_STACK_BACKEND_A:-18081}"
BACKEND_B="${RUSTGATE_STACK_BACKEND_B:-18082}"
STATIC_DIR="${RUSTGATE_STATIC_DIR:-$ROOT/frontend/dist}"
PROFILE=demo
FRESH=0
SEED=0
while [ $# -gt 0 ]; do
  case "$1" in
    --fresh) FRESH=1 ;;
    --seed) SEED=1 ;;
    --profile) PROFILE="$2"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
if [ "$SEED" = 1 ] && [ "$PROFILE" != demo ]; then echo "--seed is only for the demo profile" >&2; exit 2; fi
for b in rustgate-controller rustgate-proxy rustgate-agent; do
  [ -x "$BIN/$b" ] || { echo "missing $BIN/$b: run 'cargo build --workspace' first" >&2; exit 1; }
done
[ -f "$STATIC_DIR/index.html" ] || echo "warning: $STATIC_DIR has no index.html; run 'npm run build' in frontend/ for the console" >&2

PG_URL_BASE="$("$ROOT/scripts/pg-local.sh" start | sed 's#/rustgate$##')"
if [ "$FRESH" = 1 ]; then
  rm -rf "$STACK_DIR"
  psql "$PG_URL_BASE/postgres" -qc "DROP DATABASE IF EXISTS $DB_NAME WITH (FORCE)" >/dev/null
fi
psql "$PG_URL_BASE/postgres" -tAc "SELECT 1 FROM pg_database WHERE datname='$DB_NAME'" | grep -q 1 \
  || psql "$PG_URL_BASE/postgres" -qc "CREATE DATABASE $DB_NAME" >/dev/null
DATABASE_URL="$PG_URL_BASE/$DB_NAME"

mkdir -p "$STACK_DIR"
chmod 700 "$STACK_DIR"
umask 077
[ -f "$STACK_DIR/master.key" ] || openssl rand -hex 32 > "$STACK_DIR/master.key"
[ -f "$STACK_DIR/proxy-admin-token" ] || openssl rand -hex 32 > "$STACK_DIR/proxy-admin-token"
# Controller -> proxy admin link: TLS 1.3, X25519MLKEM768 only (D-020).
RUSTGATE_ADMIN_KEY_MODE=0600 "$ROOT/scripts/gen-admin-tls.sh" "$STACK_DIR" localhost 127.0.0.1 >/dev/null
for name in a b; do
  mkdir -p "$STACK_DIR/www-$name"
  echo "fixture backend $name" > "$STACK_DIR/www-$name/index.html"
  echo ok > "$STACK_DIR/www-$name/healthz"
done

PIDS=()
cleanup() {
  trap - EXIT INT TERM
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

wait_http() {
  for _ in $(seq 1 100); do curl -fs --noproxy '*' -o /dev/null "$1" && return 0; sleep 0.2; done
  echo "timed out waiting for $1" >&2; return 1
}

python3 -m http.server "$BACKEND_A" --bind 127.0.0.1 --directory "$STACK_DIR/www-a" >"$STACK_DIR/backend-a.log" 2>&1 & PIDS+=($!)
python3 -m http.server "$BACKEND_B" --bind 127.0.0.1 --directory "$STACK_DIR/www-b" >"$STACK_DIR/backend-b.log" 2>&1 & PIDS+=($!)

RUST_LOG="${RUST_LOG:-info}" "$BIN/rustgate-proxy" --http-listen "$PROXY_HTTP" --admin-listen "$PROXY_ADMIN" \
  --state-dir "$STACK_DIR/proxy-state" --admin-token-file "$STACK_DIR/proxy-admin-token" --threads 2 \
  --admin-tls-cert "$STACK_DIR/admin-tls.pem" --admin-tls-key "$STACK_DIR/admin-tls.key" \
  >"$STACK_DIR/proxy.log" 2>&1 & PIDS+=($!)
# Host curl may lack ML-KEM, so probe with the proxy's own pinned-TLS healthcheck.
for _ in $(seq 1 100); do
  RUSTGATE_PROXY_ADMIN_TLS_CERT="$STACK_DIR/admin-tls.pem" "$BIN/rustgate-proxy" healthcheck "$PROXY_ADMIN" && break
  sleep 0.2
done
RUSTGATE_PROXY_ADMIN_TLS_CERT="$STACK_DIR/admin-tls.pem" "$BIN/rustgate-proxy" healthcheck "$PROXY_ADMIN" \
  || { echo "timed out waiting for the proxy admin listener" >&2; exit 1; }

RUST_LOG="${RUST_LOG:-info}" "$BIN/rustgate-controller" --database-url "$DATABASE_URL" --listen "$CONSOLE" \
  --agent-listen "$AGENT" --master-key-file "$STACK_DIR/master.key" --proxy-admin-url "https://$PROXY_ADMIN" \
  --proxy-admin-ca-file "$STACK_DIR/admin-ca.pem" --proxy-admin-token-file "$STACK_DIR/proxy-admin-token" --static-dir "$STATIC_DIR" --profile "$PROFILE" \
  --cookie-secure false --proxy-poll-secs 2 >"$STACK_DIR/controller.log" 2>&1 & PIDS+=($!)
wait_http "http://$CONSOLE/readyz"

if [ "$SEED" = 1 ]; then
  python3 "$ROOT/scripts/demo-seed.py" --console "http://$CONSOLE" --dir "$STACK_DIR" \
    --backends "127.0.0.1:$BACKEND_A,127.0.0.1:$BACKEND_B"
  if [ ! -f "$STACK_DIR/agent/identity.json" ]; then
    "$BIN/rustgate-agent" --controller "https://$AGENT" --state-dir "$STACK_DIR/agent" enroll \
      --token-file "$STACK_DIR/enroll-token" --ca-file "$STACK_DIR/controller-ca.pem" --name demo-agent
  fi
  rm -f "$STACK_DIR/enroll-token"
  RUST_LOG=info "$BIN/rustgate-agent" --controller "https://$AGENT" --state-dir "$STACK_DIR/agent" run --fixture demo \
    >"$STACK_DIR/agent.log" 2>&1 & PIDS+=($!)
fi

cat > "$STACK_DIR/stack.env" <<ENV
RUSTGATE_CONSOLE_URL=http://$CONSOLE
RUSTGATE_AGENT_URL=https://$AGENT
RUSTGATE_PROXY_URL=http://$PROXY_HTTP
RUSTGATE_BACKENDS=127.0.0.1:$BACKEND_A,127.0.0.1:$BACKEND_B
RUSTGATE_STACK_DIR=$STACK_DIR
RUSTGATE_PROFILE=$PROFILE
ENV
echo "RustGate $PROFILE stack is up:"
echo "  console  http://$CONSOLE   (logs in $STACK_DIR/*.log)"
echo "  proxy    http://$PROXY_HTTP"
echo "  backends 127.0.0.1:$BACKEND_A, 127.0.0.1:$BACKEND_B (fixtures)"
[ "$SEED" = 1 ] && echo "  admin    username 'admin', password in $STACK_DIR/admin-password"
echo "Press Ctrl-C to stop."
wait -n "${PIDS[@]}"
echo "a stack process exited; stopping" >&2
exit 1
