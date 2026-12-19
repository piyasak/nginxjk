#!/usr/bin/env bash
# One-time setup when the codespace is created. Installs what CI installs
# (.github/workflows/ci.yml) so `make lint`, `make test` and `make e2e` behave the same.
# It does not build the project (that takes a while; run `make build` when ready) and it
# does not start Docker containers.
set -euo pipefail
cd "$(dirname "$0")/.."

sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  cmake clang libssl-dev pkg-config postgresql-16 python3 openssl
# The package may start a system PostgreSQL on 5432; tests use their own on 55432.
sudo service postgresql stop >/dev/null 2>&1 || true

rustup toolchain install   # no argument: installs the channel and components in rust-toolchain.toml
(cd frontend && npm ci --no-audit --no-fund && npx playwright install --with-deps chromium)

make prereqs
cat <<'MSG'

RustGate codespace is ready. Next steps (docs/lab-testing.md, stage 1):
  make test        all unit, API and integration tests
  make e2e         browser workflows
  ./install.sh     build the images and start the Compose stack in this codespace's Docker
MSG
