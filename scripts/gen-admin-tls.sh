#!/usr/bin/env bash
# Generate the certificate for the proxy admin listener (controller -> proxy link, D-020).
#
#   scripts/gen-admin-tls.sh DIR [NAME ...]     (default names: proxy localhost 127.0.0.1)
#
# Writes DIR/admin-ca.pem (given to the controller), DIR/admin-tls.pem and
# DIR/admin-tls.key (given to the proxy). A one-off CA signs the certificate and its
# private key is discarded, so nothing else can ever be signed by it. Existing files are
# kept; to rotate, delete the three files, rerun, and restart proxy and controller.
# ECDSA P-256 certificates; the link's key exchange is X25519MLKEM768 (set in code).
set -euo pipefail
[ $# -ge 1 ] || { echo "usage: $0 DIR [NAME ...]" >&2; exit 2; }
DIR="$1"; shift
NAMES=("$@")
[ ${#NAMES[@]} -gt 0 ] || NAMES=(proxy localhost 127.0.0.1)
if [ -s "$DIR/admin-ca.pem" ] && [ -s "$DIR/admin-tls.pem" ] && [ -s "$DIR/admin-tls.key" ]; then
  echo "kept     $DIR/admin-ca.pem, admin-tls.pem, admin-tls.key"
  exit 0
fi
SAN=""
for n in "${NAMES[@]}"; do
  if [[ "$n" =~ ^[0-9.]+$ || "$n" == *:* ]]; then SAN="$SAN,IP:$n"; else SAN="$SAN,DNS:$n"; fi
done
SAN="${SAN#,}"
TMP="$(mktemp -d)"
cleanup() { rm -f "${TMP:?}"/*; rmdir "${TMP:?}"; }
trap cleanup EXIT
umask 077
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/ca.key" 2>/dev/null
openssl req -x509 -new -key "$TMP/ca.key" -sha256 -days 825 -subj "/CN=RustGate proxy admin CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$TMP/ca.pem"
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -out "$TMP/tls.key"
openssl req -new -key "$TMP/tls.key" -subj "/CN=rustgate-proxy-admin" -out "$TMP/tls.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$SAN" >"$TMP/ext"
openssl x509 -req -in "$TMP/tls.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca.key" -CAcreateserial -days 825 -sha256 \
  -extfile "$TMP/ext" -out "$TMP/tls.pem" 2>/dev/null
# Same convention as gen-secrets.sh: readable files inside an owner-only directory, so a
# non-root container user can read the bind mount while other host users cannot.
# Set RUSTGATE_ADMIN_KEY_MODE=0600 when the proxy runs as the same user (local stack).
mkdir -p "$DIR"
chmod 700 "$DIR"
install -m 0644 "$TMP/ca.pem" "$DIR/admin-ca.pem"
install -m 0644 "$TMP/tls.pem" "$DIR/admin-tls.pem"
install -m "${RUSTGATE_ADMIN_KEY_MODE:-0644}" "$TMP/tls.key" "$DIR/admin-tls.key"
echo "created  $DIR/admin-ca.pem, admin-tls.pem, admin-tls.key (SAN $SAN)"
