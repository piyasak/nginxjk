# RustGate status log

Resume point for future sessions. Newest entries at the bottom of each section.

## Milestones

| Stage | State | Evidence |
|---|---|---|
| M0 | in progress | workspace builds; domain + contracts unit tests pass |
| M1 | in progress | proxy real-process tests pass (round robin to two fixture backends, rejected snapshot keeps revision, rollback as new revision) |
| M2 | in progress | proxy TLS/SNI rotation, health, 502/503/504, CIDR, 429, body limit, WebSocket continuity tests pass |
| M3 | not started | |
| M4 | not started | |
| M5 | not started | |

## Log

- 2026-12-18: Inspected repo (only PRD/CLAUDE/START-HERE present). Toolchain: Rust 1.97, Node 22, PostgreSQL 16 binaries, Docker client (no daemon; never auto-connected).
- `cargo test -p rustgate-domain` → 50 passed. `cargo test -p rustgate-contracts` → 6 passed. `cargo test -p rustgate-proxy` → 11 passed (real Pingora process).
