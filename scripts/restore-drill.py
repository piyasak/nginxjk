#!/usr/bin/env python3
"""Backup and restore drill on local disposable resources (PRD section 7, Recovery).

1. Start a source stack (pilot profile) in .data/drill-src, publish revision 1 (backend a)
   and revision 2 (backend b) through the API.
2. Back up: pg_dump of the database, the master key file and the proxy state directory.
3. Stop the source stack entirely.
4. Restore into a separate database and directory on different ports and time it until
   the proxy serves the restored revision and the controller is ready.
5. Verify login, active revision, append-only audit continuity and the served content,
   then roll back to revision 1 and confirm the proxy serves backend a.
Prints one RESTORE_RESULT JSON line. Uses only scripts/local-stack.sh and the public API.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

from rgclient import Client

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PASSWORD = "drill-admin-password-1"
PG = "postgres://rustgate@127.0.0.1:55432"
# Fixed ports must stay below Linux's ephemeral range (32768-60999 by default): a port in that
# range can be held briefly by any outbound connection, and the controller then can't bind it.
# 26080-27280 is also clear of `make dev` (8088, 18080-19180) and `make e2e` (28080-29180).
BASE = int(os.environ.get("RUSTGATE_DRILL_PORT_BASE", "26000"))


def stack(name, db, offset, fresh):
    d = os.path.join(ROOT, ".data", name)
    env = dict(os.environ)
    env.update({
        "RUSTGATE_STACK_DIR": d, "RUSTGATE_STACK_DB": db,
        "RUSTGATE_STACK_CONSOLE": f"127.0.0.1:{BASE + 88 + offset}", "RUSTGATE_STACK_AGENT": f"127.0.0.1:{BASE + 443 + offset}",
        "RUSTGATE_STACK_PROXY_HTTP": f"127.0.0.1:{BASE + 80 + offset}", "RUSTGATE_STACK_PROXY_ADMIN": f"127.0.0.1:{BASE + 1180 + offset}",
        "RUSTGATE_STACK_BACKEND_A": str(BASE + 81 + offset), "RUSTGATE_STACK_BACKEND_B": str(BASE + 82 + offset), "RUST_LOG": "warn",
    })
    args = [os.path.join(ROOT, "scripts/local-stack.sh"), "--profile", "pilot"] + (["--fresh"] if fresh else [])
    p = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True)
    return p, d, f"http://127.0.0.1:{BASE + 88 + offset}", f"127.0.0.1:{BASE + 80 + offset}", (BASE + 81 + offset, BASE + 82 + offset)


def wait(url, stack_dir=None, proc=None, timeout=60):
    deadline = time.time() + timeout
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    while time.time() < deadline:
        try:
            with opener.open(url, timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            pass
        time.sleep(0.2)
    # Say why: the stack script's own output if it exited, and the end of each component log.
    if proc is not None and proc.poll() is not None:
        print(f"stack script exited with {proc.returncode}:\n{proc.stderr.read().decode(errors='replace')[-4000:]}", file=sys.stderr)
    if stack_dir and os.path.isdir(stack_dir):
        for name in sorted(os.listdir(stack_dir)):
            if name.endswith(".log"):
                with open(os.path.join(stack_dir, name), errors="replace") as fh:
                    print(f"--- {name} (last lines)\n" + "".join(fh.readlines()[-20:]), file=sys.stderr)
    sys.exit(f"timed out waiting for {url}")


def via_proxy(proxy, host):
    import http.client
    try:
        c = http.client.HTTPConnection(proxy, timeout=5)
        c.request("GET", "/", headers={"Host": host})
        r = c.getresponse()
        return r.status, r.read().decode()
    except OSError:
        return 0, ""


def stop(p):
    try:
        os.killpg(p.pid, signal.SIGTERM)
        p.wait(timeout=30)
    except ProcessLookupError:
        pass
    except subprocess.TimeoutExpired:
        # A stack that failed half-way can be slow to stop; don't leave it running, and don't
        # hide the drill's own error behind this one.
        os.killpg(p.pid, signal.SIGKILL)
        p.wait(timeout=10)


def publish(c):
    gw = c.must("GET", "/api/v1/gateways")[0][0]
    rev, _ = c.must("POST", "/api/v1/revisions", {"expected_active_revision": gw["active_revision"]})
    ch, _ = c.must("POST", "/api/v1/changes", {"kind": "publish", "revision_id": rev["id"]})
    job = c.execute(ch["id"])
    assert job["status"] == "succeeded", job
    return rev


def main():
    for b in ("rustgate-controller", "rustgate-proxy"):
        if not os.access(os.path.join(ROOT, "target/debug", b), os.X_OK):
            sys.exit("build first: cargo build --workspace")
    src, src_dir, src_url, src_proxy, (pa, pb) = stack("drill-src", "rustgate_drill_src", 0, True)
    try:
        wait(f"{src_url}/readyz", src_dir, src)
        c = Client(src_url)
        c.must("POST", "/api/v1/bootstrap", {"username": "admin", "display_name": "Drill admin", "password": PASSWORD})
        c.login("admin", PASSWORD)
        gw, hdrs = c.must("GET", "/api/v1/gateways/" + c.must("GET", "/api/v1/gateways")[0][0]["id"])
        c.must("PATCH", f"/api/v1/gateways/{gw['id']}", {"approved_networks": ["127.0.0.0/8"]}, {"if-match": hdrs["etag"]})
        pool_a, _ = c.must("POST", "/api/v1/pools", {"name": "a", "targets": [f"127.0.0.1:{pa}"]})
        pool_b, _ = c.must("POST", "/api/v1/pools", {"name": "b", "targets": [f"127.0.0.1:{pb}"]})
        route, _ = c.must("POST", "/api/v1/routes", {"host": "drill.test", "prefix": "/", "pool_id": pool_a["id"]})
        rev1 = publish(c)
        r, h = c.must("GET", f"/api/v1/routes/{route['id']}")
        c.must("PATCH", f"/api/v1/routes/{route['id']}", {"pool_id": pool_b["id"]}, {"if-match": h["etag"]})
        rev2 = publish(c)
        assert "backend b" in via_proxy(src_proxy, "drill.test")[1]
        audit_before = len(c.must("GET", "/api/v1/audit?limit=500")[0]["items"])

        backup = os.path.join(ROOT, ".data", "drill-backup")
        shutil.rmtree(backup, ignore_errors=True)
        os.makedirs(backup, mode=0o700)
        t0 = time.time()
        subprocess.run(["pg_dump", "-Fc", "-f", os.path.join(backup, "db.dump"), f"{PG}/rustgate_drill_src"], check=True)
        for f in ("master.key", "proxy-admin-token"):
            shutil.copy2(os.path.join(src_dir, f), os.path.join(backup, f))
        shutil.copytree(os.path.join(src_dir, "proxy-state"), os.path.join(backup, "proxy-state"))
        backup_secs = time.time() - t0
    finally:
        stop(src)

    # Restore into an isolated database and directory with different ports.
    dst_dir = os.path.join(ROOT, ".data", "drill-restore")
    shutil.rmtree(dst_dir, ignore_errors=True)
    t1 = time.time()
    subprocess.run(["psql", f"{PG}/postgres", "-qc", "DROP DATABASE IF EXISTS rustgate_drill_restore WITH (FORCE)"], check=True, capture_output=True)
    subprocess.run(["psql", f"{PG}/postgres", "-qc", "CREATE DATABASE rustgate_drill_restore"], check=True)
    subprocess.run(["pg_restore", "--no-owner", "-d", f"{PG}/rustgate_drill_restore", os.path.join(backup, "db.dump")], check=True)
    os.makedirs(dst_dir, mode=0o700)
    for f in ("master.key", "proxy-admin-token"):
        shutil.copy2(os.path.join(backup, f), os.path.join(dst_dir, f))
    shutil.copytree(os.path.join(backup, "proxy-state"), os.path.join(dst_dir, "proxy-state"))
    dst, _, dst_url, dst_proxy, _ = stack("drill-restore", "rustgate_drill_restore", 100, False)
    try:
        wait(f"{dst_url}/readyz", dst_dir, dst)
        # Backends of the restored environment listen on their own ports; the restored
        # revision still names the source ports, so serve them again for the drill.
        fixtures = [subprocess.Popen([sys.executable, "-m", "http.server", str(p), "--bind", "127.0.0.1", "--directory", os.path.join(dst_dir, f"www-{n}")],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for p, n in ((pa, "a"), (pb, "b"))]
        try:
            deadline = time.time() + 30
            while "backend b" not in via_proxy(dst_proxy, "drill.test")[1] and time.time() < deadline:
                time.sleep(0.2)
            restore_secs = time.time() - t1
            served_after_restore = via_proxy(dst_proxy, "drill.test")
            c = Client(dst_url)
            c.login("admin", PASSWORD)
            gw = c.must("GET", "/api/v1/gateways")[0][0]
            audit_after = len(c.must("GET", "/api/v1/audit?limit=500")[0]["items"])
            # Secrets decrypt with the restored key: the controller CA loaded at start-up.
            ch, _ = c.must("POST", "/api/v1/changes", {"kind": "rollback", "target_revision_id": rev1["id"]})
            job = c.execute(ch["id"])
            time.sleep(0.5)
            served_after_rollback = via_proxy(dst_proxy, "drill.test")
            gw_after = c.must("GET", "/api/v1/gateways")[0][0]
        finally:
            for f in fixtures:
                f.terminate()
    finally:
        stop(dst)
    result = {
        "backup_secs": round(backup_secs, 2), "restore_to_serving_secs": round(restore_secs, 2),
        "active_revision_restored": gw["active_revision"], "expected_revision": rev2["number"],
        "served_after_restore": served_after_restore[1].strip(), "audit_entries_before_backup": audit_before,
        "audit_entries_after_restore": audit_after, "rollback_job": job["status"],
        "active_revision_after_rollback": gw_after["active_revision"], "served_after_rollback": served_after_rollback[1].strip(),
    }
    print("RESTORE_RESULT " + json.dumps(result))
    ok = (gw["active_revision"] == rev2["number"] and "backend b" in served_after_restore[1] and audit_after >= audit_before
          and job["status"] == "succeeded" and "backend a" in served_after_rollback[1])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
