"""Integration-test fixtures. These tests need the packages in requirements-dev.txt
(FastAPI, SQLAlchemy, httpx, ...); they were not run in the current workspace."""
import os
import hashlib
import tempfile
import types
import uuid
from pathlib import Path

TMP = tempfile.mkdtemp(prefix="trustmesh-tests-")
os.environ.update({
    "ENVIRONMENT": "test", "SECRET_KEY": "test-secret-key-test-secret-key-0000", "DATABASE_URL": "sqlite://",
    "STORAGE_DIR": str(Path(TMP) / "storage"), "EMAIL_BACKEND": "disabled", "RATE_LIMIT_ENABLED": "false",
    "ALLOWED_ORIGINS": "http://testserver", "COMPELLIO_BASE_URL": "",
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app.models  # noqa: E402,F401
from app.core.config import get_settings  # noqa: E402
from app.core.canonical import canonical_json  # noqa: E402
from app.core.db import Base, get_engine, get_session_factory, reset_engine  # noqa: E402
from app.integrations.compellio import CreatedRecord, Delivery, RegistryError, RegistryRecord, RetryPolicy  # noqa: E402
from app.main import app  # noqa: E402
from app.modules.auth.deps import get_registry_client  # noqa: E402
from app.modules.registry.service import process_due  # noqa: E402

PASSWORD = "correct horse battery staple"


class FakeRegistry:
    """Stand-in for CompellioClient (same interface). Clearly a test double, never used at runtime."""

    def __init__(self):
        self.tars, self.created = {}, 0
        self.fail_create = None
        self.fail_read = None
        self.cfg = types.SimpleNamespace(host_label="fake-registry.invalid", blockchain_rpc_url="fake-chain",
                                         blockchain_problems=lambda: [])

    def create_record(self, payload):
        if self.fail_create:
            raise self.fail_create
        payload_hash = hashlib.sha256(canonical_json(payload)).hexdigest()
        tid = "urn:tar:eip155.31337:" + payload_hash[:40]
        checksum = "0x" + payload_hash
        self.tars[tid] = {"data": payload, "checksum": checksum, "version": 1}
        self.created += 1
        return CreatedRecord(tid, None, checksum, 1, payload,
                             {"id": tid, "data": payload, "checksum": checksum, "version": 1}, 201, 1)

    def read_record(self, tar_id, version=None):
        if self.fail_read:
            raise self.fail_read
        if tar_id not in self.tars:
            raise RegistryError("not_found", "no such record", delivery=Delivery.REJECTED, status=404)
        record = self.tars[tar_id]
        return RegistryRecord(tar_id, record["data"], record["checksum"], record["version"], {}, 200)

    def read_on_chain_checksum(self, tar_id, version):
        return self.tars[tar_id]["checksum"]


def down():
    return RegistryError("connection_failed", "registry down", delivery=Delivery.NOT_DELIVERED, retryable=True)


@pytest.fixture(autouse=True)
def database():
    get_settings().storage_dir = Path(tempfile.mkdtemp(prefix="st-", dir=TMP))  # isolated per test
    reset_engine()
    engine = get_engine()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield engine
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)


@pytest.fixture()
def registry():
    fake = FakeRegistry()
    app.dependency_overrides[get_registry_client] = lambda: fake
    return fake


@pytest.fixture()
def no_registry():
    app.dependency_overrides[get_registry_client] = lambda: None


@pytest.fixture()
def outbox():
    """Run the registration worker once, synchronously, against a registry double."""
    def run(fake, **kw):
        with get_session_factory()() as db:
            return process_due(db, fake, RetryPolicy(base_seconds=0, jitter=0), limit=50, **kw)
    return run


class Actor:
    def __init__(self, email, org_name, slug):
        self.email, self.org_name, self.slug = email, org_name, slug
        self.c = TestClient(app)
        self.org_id = None

    def signup(self, role_owner=True):
        r = self.c.post("/api/auth/register", json={"email": self.email, "full_name": self.org_name + " Admin", "password": PASSWORD})
        assert r.status_code == 201, r.text
        self.login()
        if role_owner:
            r = self.c.post("/api/organizations", json={"name": self.org_name, "slug": self.slug})
            assert r.status_code == 201, r.text
            self.org_id = r.json()["id"]
            self.login()
        return self

    def login(self, password=PASSWORD):
        r = self.c.post("/api/auth/login", json={"email": self.email, "password": password})
        assert r.status_code == 200, r.text
        self.c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
        return r.json()

    def upload(self, incident_id, data, name="report.pdf", title="Incident report", evidence_id=None):
        form = {"title": title}
        if evidence_id:
            form["evidence_id"] = evidence_id
        return self.c.post(f"/api/incidents/{incident_id}/evidence", files={"file": (name, data, "application/octet-stream")}, data=form)

    def verify(self, evidence_id, data, name="report.pdf", version_id=None):
        form = {"evidence_id": evidence_id}
        if version_id:
            form["version_id"] = version_id
        return self.c.post("/api/verification", files={"file": (name, data, "application/pdf")}, data=form)


def make_pdf(extra=b""):
    return b"%PDF-1.7\n" + os.urandom(48) + extra + b"\n%%EOF\n"


@pytest.fixture()
def world():
    """Two organizations (A reports, B is notified) and a third unrelated one (C)."""
    a = Actor("a-admin@example.com", "Org Alpha", "org-alpha").signup()
    b = Actor("b-admin@example.com", "Org Bravo", "org-bravo").signup()
    c = Actor("c-admin@example.com", "Org Charlie", "org-charlie").signup()
    return types.SimpleNamespace(a=a, b=b, c=c)


@pytest.fixture()
def flow(world, registry):
    """A creates an incident, uploads a PDF (shared) and a private note, reports to B."""
    a, b = world.a, world.b
    b_org = a.c.get("/api/organizations/lookup", params={"slug": "org-bravo"}).json()
    inc = a.c.post("/api/incidents", json={"title": "Ransomware on file server", "description": "Details", "severity": "high",
                                           "notified_organization_id": b_org["id"]})
    assert inc.status_code == 201, inc.text
    incident_id = inc.json()["id"]
    pdf = make_pdf()
    ev = a.upload(incident_id, pdf)
    assert ev.status_code == 201, ev.text
    private = a.upload(incident_id, make_pdf(b"private"), title="Internal notes")
    assert private.status_code == 201
    assert a.c.post(f"/api/evidence/{ev.json()['id']}/share").status_code == 200
    assert a.c.post(f"/api/incidents/{incident_id}/report").status_code == 200
    return types.SimpleNamespace(**vars(world), incident_id=incident_id, evidence=ev.json(), private=private.json(), pdf=pdf)
