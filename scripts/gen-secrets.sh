#!/usr/bin/env bash
# Generate local deployment secrets for deploy/compose.yaml. Never commit deploy/secrets/.
# Files are world-readable inside an owner-only directory so the non-root container user
# can read the bind-mounted file while other host users cannot reach the directory.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)/deploy/secrets"
mkdir -p "$DIR"
chmod 700 "$DIR"
gen() {
  if [ -s "$DIR/$1" ]; then echo "kept     $DIR/$1"; return; fi
  ( umask 022; openssl rand -hex 32 > "$DIR/$1" )
  echo "created  $DIR/$1"
}
gen master.key
gen proxy-admin-token
gen postgres-password
# Proxy admin listener certificate (controller -> proxy link, PQ-only TLS 1.3, D-020).
"$(dirname "$0")/gen-admin-tls.sh" "$DIR" proxy localhost 127.0.0.1
echo "Back up master.key with the database: encrypted secrets cannot be read without it."
