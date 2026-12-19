#!/usr/bin/env bash
# Build Pebble (Let's Encrypt's ACME test server) and its DNS test server into
# target/pebble for the automatic-HTTPS integration test (WS-02). Needs Go and access to
# the Go module proxy. Pebble issues untrusted test certificates only; nothing here
# contacts a real certificate authority.
set -euo pipefail
VERSION="${PEBBLE_VERSION:-v2.10.3}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/target/pebble"
GO="${GO:-$(command -v go || echo /usr/local/go/bin/go)}"
[ -x "$GO" ] || { echo "Go is required to build Pebble (https://go.dev/dl/)" >&2; exit 1; }
mkdir -p "$OUT/bin" "$OUT/gopath"
export GOPATH="$OUT/gopath" GOBIN="$OUT/bin" GOFLAGS=-modcacherw
"$GO" install "github.com/letsencrypt/pebble/v2/cmd/pebble@$VERSION" "github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@$VERSION"
SRC="$GOPATH/pkg/mod/github.com/letsencrypt/pebble/v2@$VERSION/test/certs"
rm -rf "${OUT:?}/certs"
cp -r "$SRC" "$OUT/certs"
chmod -R u+w "$OUT/certs"
echo "Pebble $VERSION ready in $OUT (bin/, certs/)"
