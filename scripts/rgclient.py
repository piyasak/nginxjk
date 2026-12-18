"""Minimal stdlib client for the RustGate console API (used by the demo and drill scripts)."""
import http.cookiejar
import json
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

    def login(self, username, password):
        self.must("POST", "/api/v1/session", {"username": username, "password": password})
        me, _ = self.must("GET", "/api/v1/session")
        self.csrf = me["csrf_token"]
        return me

    def wait_job(self, job_id, timeout=60):
        import time
        deadline = time.time() + timeout
        while time.time() < deadline:
            job, _ = self.must("GET", f"/api/v1/jobs/{job_id}")
            if job["status"] not in ("queued", "running"):
                return job
            time.sleep(0.3)
        sys.exit(f"job {job_id} did not finish")

    def execute(self, change_id):
        import uuid
        acc, _ = self.must("POST", f"/api/v1/changes/{change_id}/execute", {}, {"idempotency-key": str(uuid.uuid4())}, ok=(202,))
        return self.wait_job(acc["job_id"])
