import re

from app.integrations.compellio import Delivery, RegistryError
from tests.integration.conftest import down, make_pdf


def evidence_records(a):
    return [r for r in a.c.get("/api/registry/records").json()["items"] if r["subject_type"] == "evidence_version"]


def upload_one(a):
    iid = a.c.post("/api/incidents", json={"title": "Credential theft"}).json()["id"]
    r = a.upload(iid, make_pdf())
    assert r.status_code == 201
    return r.json()


def test_registry_outage_never_loses_evidence_and_never_shows_success(world, registry, outbox):
    registry.fail_create = down()
    ev = upload_one(world.a)
    outbox(registry)
    rec = evidence_records(world.a)[0]
    assert rec["status"] == "retry_scheduled" and rec["external_id"] is None
    assert rec["last_error_code"] == "connection_failed" and rec["registered_at"] is None
    assert world.a.c.get(f"/api/evidence/{ev['id']}").status_code == 200
    dash = world.a.c.get("/api/dashboard").json()
    assert dash["evidence"]["registered"] == 0 and dash["evidence"]["registration_in_progress"] == 1
    registry.fail_create = None
    outbox(registry)
    rec = evidence_records(world.a)[0]
    assert rec["status"] == "registered"
    assert re.fullmatch(r"urn:tar:eip155\.31337:[0-9a-f]{40}", rec["external_id"])
    assert world.a.c.get("/api/dashboard").json()["evidence"]["registered"] == 1


def test_permanent_rejection_fails_without_retry_storm_and_can_be_retried_by_hand(world, registry, outbox):
    registry.fail_create = RegistryError("auth_failed", "rejected", delivery=Delivery.REJECTED, status=401)
    upload_one(world.a)
    outbox(registry)
    outbox(registry)
    rec = evidence_records(world.a)[0]
    assert rec["status"] == "failed" and rec["attempts"] == 1
    registry.fail_create = None
    assert world.a.c.post(f"/api/registry/records/{rec['id']}/retry").status_code == 200
    outbox(registry)
    assert evidence_records(world.a)[0]["status"] == "registered"


def test_ambiguous_failures_are_flagged_as_possible_duplicates(world, registry, outbox):
    registry.fail_create = RegistryError("timeout", "timed out", delivery=Delivery.AMBIGUOUS, retryable=True)
    upload_one(world.a)
    outbox(registry)
    registry.fail_create = None
    outbox(registry)
    rec = evidence_records(world.a)[0]
    assert rec["status"] == "registered" and rec["ambiguous_attempts"] == 1 and rec["possible_duplicate"] is True


def test_one_registration_per_evidence_version(world, registry, outbox):
    upload_one(world.a)
    for _ in range(3):
        outbox(registry)
    assert registry.created == 1 and len(evidence_records(world.a)) == 1


def test_accepted_without_permanent_id_is_submitted_not_registered(world, registry, outbox):
    original = registry.create_record
    from app.integrations.compellio import CreatedRecord
    registry.create_record = lambda payload: CreatedRecord(None, "receipt-1", None, None, None, {"receipt": "receipt-1"}, 202, 1)
    upload_one(world.a)
    outbox(registry)
    rec = evidence_records(world.a)[0]
    assert rec["status"] == "submitted" and rec["external_id"] is None and rec["external_receipt"] == "receipt-1"
    registry.create_record = original


def test_integration_status_is_honest_about_what_is_not_verified(world, no_registry):
    s = world.a.c.get("/api/integration/status").json()
    assert s["mode"] == "not_configured" and s["round_trip_verified"] is False
    assert s["contract"]["read_path_basis"].startswith("BlockJump Getting Started guide:")
    assert s["contract"]["api_key_configured"] is False


def test_unconfigured_integration_keeps_registrations_queued(world, no_registry):
    upload_one(world.a)
    rec = evidence_records(world.a)[0]
    assert rec["status"] == "pending" and rec["external_id"] is None
    assert world.a.c.get("/api/dashboard").json()["registry"]["mode"] == "not_configured"


def test_registry_records_are_private_to_their_organization(flow, registry, outbox):
    outbox(registry)
    assert len(flow.a.c.get("/api/registry/records").json()["items"]) >= 2
    assert flow.b.c.get("/api/registry/records").json()["items"] == []
    rec = flow.a.c.get("/api/registry/records").json()["items"][0]
    assert flow.b.c.post(f"/api/registry/records/{rec['id']}/retry").status_code == 404
