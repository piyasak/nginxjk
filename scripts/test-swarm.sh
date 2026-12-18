#!/usr/bin/env bash
# Opt-in live Swarm test. Never run against a developer or production swarm.
# Requires RUSTGATE_TEST_SWARM_HOST (explicit lab endpoint) and RUSTGATE_TEST_SWARM_CONFIRM=disposable;
# the test itself also refuses unless a manager is labelled rustgate.test=disposable.
set -euo pipefail
if [ -z "${RUSTGATE_TEST_SWARM_HOST:-}" ] || [ "${RUSTGATE_TEST_SWARM_CONFIRM:-}" != "disposable" ]; then
  cat >&2 <<'MSG'
test-swarm is opt-in and runs only against a disposable lab Swarm. To run it:
  1. Build a throwaway Swarm (separate VMs or a dedicated dind host), never your own.
  2. Label a manager:  docker node update --label-add rustgate.test=disposable <manager>
  3. Create a replicated test service labelled rustgate.test=true
     (optional: label a worker rustgate.test.drainable=true for the drain check).
  4. RUSTGATE_TEST_SWARM_HOST=tcp://<lab-manager>:2375 RUSTGATE_TEST_SWARM_CONFIRM=disposable make test-swarm
MSG
  exit 2
fi
cd "$(dirname "$0")/.."
exec cargo test -p rustgate-agent --test live_swarm -- --ignored --nocapture
