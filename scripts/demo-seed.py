#!/usr/bin/env python3
"""Seed a local DEMO stack through the public API only (no database writes).

Bootstraps an admin with a random password (written 0600 to <dir>/admin-password),
approves loopback upstream networks, creates a draft pool and route for the fixture
backends, registers a simulated Swarm cluster and writes a single-use agent enrollment
token plus the controller CA for the fixture agent. Idempotent: re-running skips steps
that are already done. Refuses to run against a non-demo profile.
"""
import argparse
import http.cookiejar
import json
import os
import secrets
import sys
import urllib.error
import urllib.request


class Client:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""

    def call(self, method, path, body=None, headers=None):
        h = {"accept": "application/json"}
        if self.csrf and method != "GET":
            h["x-csrf-token"] = self.csrf
        data = None
        if body is not None:
            h["content-type"] = "application/json"
            data = json.dumps(body).encode()
        h.update(headers or {})
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with self.opener.open(req, timeout=15) as r:
                text = r.read().decode()
                return r.status, (json.loads(text) if text else None), r.headers
        except urllib.error.HTTPError as e:
            text = e.read().decode()
            try:
                return e.code, json.loads(text), e.headers
            except ValueError:
                return e.code, text, e.headers

    def must(self, method, path, body=None, headers=None, ok=(200, 201)):
        status, data, hdrs = self.call(method, path, body, headers)
        if status not in ok:
            sys.exit(f"{method} {path} failed: {status} {data}")
        return data, hdrs


def write_secret(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--console", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--backends", required=True)
    a = ap.parse_args()
    c = Client(a.console)
    pw_file = os.path.join(a.dir, "admin-password")

    status, boot, _ = c.call("GET", "/api/v1/bootstrap")
    if boot and boot.get("available"):
        password = secrets.token_urlsafe(18)
        write_secret(pw_file, password)
        c.must("POST", "/api/v1/bootstrap", {"username": "admin", "display_name": "Demo admin", "password": password})
    if not os.path.exists(pw_file):
        sys.exit("controller is already bootstrapped and no admin-password file exists; seed skipped")
    password = open(pw_file).read().strip()
    c.must("POST", "/api/v1/session", {"username": "admin", "password": password})
    me, _ = c.must("GET", "/api/v1/session")
    if me["profile"] != "demo":
        sys.exit("refusing to seed: controller is not running the demo profile")
    c.csrf = me["csrf_token"]

    gw = c.must("GET", "/api/v1/gateways")[0][0]
    if "127.0.0.0/8" not in gw["approved_networks"]:
        g, hdrs = c.must("GET", f"/api/v1/gateways/{gw['id']}")
        nets = sorted(set(g["approved_networks"] + ["127.0.0.0/8"]))
        c.must("PATCH", f"/api/v1/gateways/{gw['id']}", {"approved_networks": nets}, {"if-match": hdrs["etag"]})

    pools = c.must("GET", "/api/v1/pools")[0]
    pool = next((p for p in pools if p["name"] == "demo-web"), None)
    if not pool:
        pool = c.must("POST", "/api/v1/pools", {"name": "demo-web", "targets": a.backends.split(",")})[0]
    routes = c.must("GET", "/api/v1/routes")[0]
    if not any(r["host"] == "demo.localhost" for r in routes):
        c.must("POST", "/api/v1/routes", {"host": "demo.localhost", "prefix": "/", "pool_id": pool["id"]})

    clusters = c.must("GET", "/api/v1/clusters")[0]
    cluster = next((x for x in clusters if x["name"] == "demo-swarm"), None)
    if not cluster:
        cluster = c.must("POST", "/api/v1/clusters", {"name": "demo-swarm", "environment": "production", "simulated": True})[0]
    if not os.path.exists(os.path.join(a.dir, "agent", "identity.json")):
        tok = c.must("POST", f"/api/v1/clusters/{cluster['id']}/enrollment-tokens", {"kind": "agent", "ttl_minutes": 10})[0]
        write_secret(os.path.join(a.dir, "enroll-token"), tok["token"])
        write_secret(os.path.join(a.dir, "controller-ca.pem"), tok["ca_pem"])
    print("demo seed complete: draft route demo.localhost -> demo-web (publish it from the Routes page)")


if __name__ == "__main__":
    main()
