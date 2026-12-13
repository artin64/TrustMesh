#!/usr/bin/env python3
"""Two-organization demonstration against a RUNNING TrustMesh stack.

    python scripts/demo_seed.py [--base-url http://localhost:8080]

Creates two clearly labelled DEMO organizations, runs the full scenario through the public API (the same one the UI
uses) and prints what actually happened, including the real registry outcome. Nothing is simulated: if the registry
is not configured the script says so and the verification outcome reflects it. Needs `pip install requests`.
"""
import argparse
import pathlib
import secrets
import sys
import time
import uuid

import requests

# New demo accounts get a fresh password per run; no reusable credential lives in the script.
PASSWORD = secrets.token_urlsafe(24)


class Client:
    def __init__(self, base: str, label: str):
        self.base, self.label, self.csrf, self.s = base.rstrip("/"), label, None, requests.Session()

    def call(self, method, path, ok=(200, 201, 202, 204), **kw):
        headers = kw.pop("headers", {})
        if self.csrf and method != "GET":
            headers["X-CSRF-Token"] = self.csrf
        r = self.s.request(method, f"{self.base}/api{path}", headers=headers, timeout=60, **kw)
        if r.status_code not in ok:
            sys.exit(f"[{self.label}] {method} {path} -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json() if r.content and r.headers.get("content-type", "").startswith("application/json") else None

    def login(self, email):
        self.csrf = self.call("POST", "/auth/login", json={"email": email, "password": PASSWORD})["csrf_token"]

    def sign_up(self, run, tag, org_name, slug):
        email = f"demo-{tag}-{run}@example.com"
        self.call("POST", "/auth/register", json={"email": email, "full_name": f"Demo {tag.upper()} Admin", "password": PASSWORD})
        self.login(email)
        self.call("POST", "/organizations", json={"name": org_name, "slug": slug})
        self.login(email)
        return email


def demo_pdf(run: str, note: str) -> bytes:
    body = f"BT /F1 12 Tf 72 720 Td (DEMO incident report {run}. {note}) Tj ET"
    return (f"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n2 0 obj<</Length {len(body)}>>stream\n{body}\nendstream endobj\n"
            f"trailer<</Root 1 0 R>>\n%%EOF\n").encode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://localhost:8080")
    ap.add_argument("--wait", type=int, default=90, help="seconds to wait for the registry worker")
    args = ap.parse_args()
    run = uuid.uuid4().hex[:6]
    out = pathlib.Path("demo-output")
    out.mkdir(exist_ok=True)
    a, b = Client(args.base_url, "A"), Client(args.base_url, "B")
    slug_b = f"demo-bravo-{run}"
    print(f"== Setting up two DEMO organizations (run {run})")
    a.sign_up(run, "a", f"DEMO Alpha {run}", f"demo-alpha-{run}")
    b.sign_up(run, "b", f"DEMO Bravo {run}", slug_b)

    print("== Company A: create incident, upload report, share, report")
    target = a.call("GET", "/organizations/lookup", params={"slug": slug_b})
    inc = a.call("POST", "/incidents", json={"title": f"DEMO ransomware on file server {run}", "description": "Demonstration data only.",
                                             "severity": "high", "notified_organization_id": target["id"]})
    original = demo_pdf(run, "Original report.")
    (out / "report.pdf").write_bytes(original)
    ev = a.call("POST", f"/incidents/{inc['id']}/evidence", files={"file": ("report.pdf", original, "application/pdf")}, data={"title": "Incident report"})
    version = ev["latest_version"]
    print(f"   SHA-256 of the original bytes: {version['sha256']}")
    a.call("POST", f"/evidence/{ev['id']}/share")
    a.call("POST", f"/incidents/{inc['id']}/report")

    print(f"== Waiting up to {args.wait}s for the registry worker (real registration, never simulated)")
    deadline, status = time.time() + args.wait, "pending"
    while time.time() < deadline:
        cur = a.call("GET", f"/evidence/{ev['id']}")["latest_version"]["registry"]
        status = cur["status"]
        if status in ("registered", "failed"):
            break
        time.sleep(3)
    reg = a.call("GET", f"/evidence/{ev['id']}")["latest_version"]["registry"]
    print(f"   registry status: {status}   identifier: {reg['external_id']}   endpoint: {reg['registry_endpoint']}")
    if status != "registered":
        print("   NOTE: not registered (registry not configured, unreachable or rejected). See Integration page. Continuing honestly.")

    print("== Company B: acknowledge receipt, then verify")
    b.call("POST", f"/incidents/{inc['id']}/acknowledgments", json={"action": "acknowledged", "comment": "Received, triage started."})
    b.call("POST", f"/incidents/{inc['id']}/acknowledgments", json={"action": "acknowledged", "evidence_id": ev["id"]})
    res = b.call("POST", "/verification", files={"file": ("report.pdf", original, "application/pdf")}, data={"evidence_id": ev["id"]})
    print(f"   ORIGINAL  -> {res['outcome']}  (local={res['local_check']}, registry={res['registry_check']})")

    print("== Someone changes the copy, B verifies again")
    tampered = original.replace(b"Original", b"Altered ")
    (out / "report-modified.pdf").write_bytes(tampered)
    res2 = b.call("POST", "/verification", files={"file": ("report.pdf", tampered, "application/pdf")}, data={"evidence_id": ev["id"]})
    print(f"   MODIFIED  -> {res2['outcome']}  findings={res2['findings']}")

    print("== Incident history as Company A sees it (hash chain)")
    tl = a.call("GET", f"/incidents/{inc['id']}/timeline")
    for e in tl["events"]:
        print(f"   #{e['seq']:<3} {e['event_type']:<34} {e['organization_name'] or 'system':<22} {e['event_hash'][:16]}…")
    print(f"   chain intact: {tl['chain']['ok']} ({tl['chain']['checked']} events recomputed)")
    st = a.call("GET", "/integration/status")
    print(f"== Integration: mode={st['mode']}  round_trip_verified={st['round_trip_verified']}  last_error={st['last_error']}")
    print(f"Files written to {out}/ . Open {args.base_url} and sign in as demo-a-{run}@example.com / demo-b-{run}@example.com (password: {PASSWORD})")


if __name__ == "__main__":
    main()
