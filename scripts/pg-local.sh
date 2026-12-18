#!/usr/bin/env bash
# Disposable local PostgreSQL for development and tests. Data lives in .data/pg.
# Usage: scripts/pg-local.sh start|stop|status|url
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA="${RUSTGATE_PG_DATA:-$ROOT/.data/pg}"
PORT="${RUSTGATE_PG_PORT:-55432}"
BIN="${PG_BIN:-$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)}"
[ -x "$BIN/pg_ctl" ] || BIN="$(dirname "$(command -v pg_ctl)")"
run() {
  if [ "$(id -u)" = "0" ]; then runuser -u postgres -- "$@"; else "$@"; fi
}
case "${1:-start}" in
  start)
    mkdir -p "$DATA"
    if [ "$(id -u)" = "0" ]; then chown -R postgres:postgres "$(dirname "$DATA")"; chmod 700 "$DATA"; fi
    if [ ! -f "$DATA/PG_VERSION" ]; then
      run "$BIN/initdb" -D "$DATA" -U rustgate --auth=trust -E UTF8 >/dev/null
    fi
    if ! run "$BIN/pg_ctl" -D "$DATA" status >/dev/null 2>&1; then
      run "$BIN/pg_ctl" -D "$DATA" -o "-p $PORT -k /tmp -c listen_addresses=127.0.0.1 -c fsync=off" -l "$DATA/server.log" -w start >/dev/null
    fi
    for _ in $(seq 1 30); do
      "$BIN/pg_isready" -h 127.0.0.1 -p "$PORT" >/dev/null 2>&1 && break; sleep 0.5
    done
    psql -h 127.0.0.1 -p "$PORT" -U rustgate -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='rustgate'" | grep -q 1 \
      || psql -h 127.0.0.1 -p "$PORT" -U rustgate -d postgres -qc "CREATE DATABASE rustgate" 
    echo "postgres://rustgate@127.0.0.1:$PORT/rustgate"
    ;;
  stop) run "$BIN/pg_ctl" -D "$DATA" -m fast stop || true ;;
  status) run "$BIN/pg_ctl" -D "$DATA" status ;;
  url) echo "postgres://rustgate@127.0.0.1:$PORT/rustgate" ;;
  *) echo "usage: $0 start|stop|status|url" >&2; exit 2 ;;
esac
