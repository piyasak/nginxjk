# Start RustGate with Claude Code

Extract this archive into an empty project directory. If using an existing repository, merge any existing CLAUDE.md before copying. Open Claude Code from the project root and paste the following prompt.

```text
Read CLAUDE.md and RustGate-PRD.md. Implement RustGate P0 from M0 through M5 in this repository. Begin by inspecting the workspace and recording the milestones in docs/STATUS.md. Then implement immediately. Do not stop after planning or scaffolding.

First demonstrate a browser-created route that sends a real HTTP request through Pingora to a local fixture backend. Show that a rejected change preserves the active route and that rollback works. Continue with TLS, approvals, Swarm management, SOC monitoring, incident handling and the acceptance tests in the PRD.

Use only local disposable fixtures and explicitly isolated lab resources. Keep the real Docker adapter separate from test doubles. Never auto-connect to my existing Docker daemon or production cluster. If a dependency or live test is unavailable, document the exact gap, complete all independent work and provide the remaining verification commands.

Keep docs/STATUS.md current after every milestone so another session can resume. Before finishing, run the quality gates, report actual results by requirement ID, list remaining risks and give exact local startup and demo instructions. Do not claim tests passed unless you ran them.
```

## Resume after a session ends

```text
Read CLAUDE.md, RustGate-PRD.md and docs/STATUS.md. Inspect the working tree and verify the last completed milestone. Continue from the first unfinished P0 acceptance test. Preserve existing changes and update the evidence log.
```
