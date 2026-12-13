import hashlib
import re
import uuid
from pathlib import Path

from sqlalchemy import text

from app.core.config import get_settings
from tests.integration.conftest import down, make_pdf


def new_incident(a, **extra):
    r = a.c.post("/api/incidents", json={"title": "Phishing campaign", "severity": "medium", **extra})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_upload_hashes_the_original_bytes_and_queues_registration(world, registry):
    iid, pdf = new_incident(world.a), make_pdf()
    r = world.a.upload(iid, pdf)
    assert r.status_code == 201, r.text
    v = r.json()["latest_version"]
    assert v["sha256"] == hashlib.sha256(pdf).hexdigest() and v["size_bytes"] == len(pdf)
    assert v["mime_type"] == "application/pdf"
    assert v["registry"]["status"] == "pending", "queued, not claimed as registered"
    assert v["registry"]["external_id"] is None


def test_upload_validation_rejects_dangerous_or_inconsistent_files(world):
    iid = new_incident(world.a)
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
    cases = [
        (png, "report.pdf", 415, "extension_mismatch"),
        (b"MZ\x90\x00" + b"\x00" * 64, "invoice.pdf", 415, "unrecognised_content"),
        (b"#!/bin/sh\nrm -rf /\n", "notes.txt", 415, "unrecognised_content"),
        (make_pdf(), "tool.exe", 415, "extension_not_allowed"),
        (make_pdf(), "noextension", 415, "extension_not_allowed"),
        (b"", "empty.pdf", 422, "empty_file"),
    ]
    for data, name, status, code in cases:
        r = world.a.upload(iid, data, name=name)
        assert (r.status_code, r.json()["error"]["code"]) == (status, code), (name, r.text)


def test_oversized_files_are_rejected(world):
    settings, original = get_settings(), get_settings().max_upload_bytes
    settings.max_upload_bytes = 1024
    try:
        r = world.a.upload(new_incident(world.a), make_pdf(b"x" * 4096))
        assert r.status_code == 413 and r.json()["error"]["code"] == "file_too_large"
    finally:
        settings.max_upload_bytes = original


def test_stored_files_have_random_names_and_nothing_is_orphaned_after_a_rejection(world):
    iid = new_incident(world.a)
    world.a.upload(iid, make_pdf(), name="very-secret-name.pdf")
    world.a.upload(iid, b"MZ" + b"\x00" * 50, name="bad.pdf")
    files = [p for p in Path(get_settings().storage_dir).rglob("*") if p.is_file()]
    assert len(files) == 1
    assert re.fullmatch(r"[0-9a-f]{32}", files[0].name) and "secret" not in str(files[0])
    assert not list((Path(get_settings().storage_dir) / "tmp").iterdir()), "no temp files left behind"


def test_download_returns_identical_bytes_with_safe_headers(world, registry):
    pdf, iid = make_pdf(), new_incident(world.a)
    ev = world.a.upload(iid, pdf).json()
    r = world.a.c.get(f"/api/evidence/{ev['id']}/versions/{ev['latest_version']['id']}/download")
    assert r.status_code == 200 and r.content == pdf
    assert r.headers["content-disposition"].startswith("attachment")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "no-store" in r.headers["cache-control"]


def test_bytes_altered_at_rest_are_refused_and_logged(world, database):
    pdf, iid = make_pdf(), new_incident(world.a)
    ev = world.a.upload(iid, pdf).json()
    with database.connect() as conn:
        key = conn.execute(text("SELECT storage_key FROM evidence_versions")).scalar()
    from app.core.storage import Storage
    Storage(get_settings().storage_dir).path_for(key).write_bytes(pdf + b"tampered")
    r = world.a.c.get(f"/api/evidence/{ev['id']}/versions/{ev['latest_version']['id']}/download")
    assert r.status_code == 409 and r.json()["error"]["code"] == "stored_file_corrupted"
    logs = world.a.c.get("/api/audit/logs", params={"event_type": "evidence.storage_integrity_failure"}).json()
    assert logs["total"] == 1


def test_new_versions_are_additive_and_old_versions_stay_intact(world, registry):
    iid = new_incident(world.a)
    pdf1, pdf2 = make_pdf(b"one"), make_pdf(b"two")
    ev = world.a.upload(iid, pdf1).json()
    again = world.a.upload(iid, pdf2, evidence_id=ev["id"])
    assert again.status_code == 201
    versions = again.json()["versions"]
    assert [v["version_number"] for v in versions] == [1, 2] and versions[0]["sha256"] != versions[1]["sha256"]
    old = world.a.c.get(f"/api/evidence/{ev['id']}/versions/{versions[0]['id']}/download")
    assert old.content == pdf1


def test_original_document_is_confirmed_through_a_real_registry_read(flow, registry, outbox):
    outbox(registry)
    j = flow.b.verify(flow.evidence["id"], flow.pdf).json()
    assert j["outcome"] == "INTEGRITY_CONFIRMED"
    assert (j["local_check"], j["registry_check"], j["history_integrity"]) == ("match", "match", "ok")
    assert flow.a.c.get("/api/integration/status").json()["round_trip_verified"] is True


def test_modified_document_is_flagged(flow, registry, outbox):
    outbox(registry)
    j = flow.b.verify(flow.evidence["id"], flow.pdf + b"tampered").json()
    assert j["outcome"] == "INTEGRITY_COMPROMISED"
    assert "document_differs_from_recorded_hash" in j["findings"] and j["local_check"] == "mismatch"


def test_registry_outage_is_never_reported_as_tampering_or_as_confirmation(flow, registry, outbox):
    outbox(registry)
    registry.fail_read = down()
    j = flow.b.verify(flow.evidence["id"], flow.pdf).json()
    assert j["outcome"] == "REGISTRY_UNAVAILABLE" and j["registry_check"] == "unavailable"
    modified = flow.b.verify(flow.evidence["id"], flow.pdf + b"x").json()
    assert modified["outcome"] == "INTEGRITY_COMPROMISED", "a local hash mismatch stays definitive"
    assert modified["findings"] == ["document_differs_from_recorded_hash"]


def test_evidence_not_yet_registered_is_incomplete_not_confirmed(flow, registry):
    assert flow.b.verify(flow.evidence["id"], flow.pdf).json()["outcome"] == "VERIFICATION_INCOMPLETE"


def test_failed_registration_is_incomplete_not_confirmed(flow, registry, outbox):
    registry.fail_create = down()
    outbox(registry)
    assert flow.b.verify(flow.evidence["id"], flow.pdf).json()["outcome"] == "VERIFICATION_INCOMPLETE"


def test_unconfigured_registry_means_registry_unavailable(flow, no_registry):
    assert flow.b.verify(flow.evidence["id"], flow.pdf).json()["outcome"] == "REGISTRY_UNAVAILABLE"


def test_registry_that_lost_the_record_is_incomplete_not_tampering(flow, registry, outbox):
    outbox(registry)
    registry.tars.clear()
    assert flow.b.verify(flow.evidence["id"], flow.pdf).json()["outcome"] == "VERIFICATION_INCOMPLETE"


def test_registry_returning_a_different_hash_is_reported_as_compromised(flow, registry, outbox):
    outbox(registry)
    for payload in registry.tars.values():
        if "evidence" in payload.get("data", {}):
            payload["data"]["evidence"]["sha256"] = "0" * 64
    j = flow.b.verify(flow.evidence["id"], flow.pdf).json()
    assert j["outcome"] == "INTEGRITY_COMPROMISED" and "registry_hash_differs_from_document" in j["findings"]


def test_unknown_foreign_and_private_evidence_all_report_not_found(flow):
    assert flow.b.verify(str(uuid.uuid4()), flow.pdf).json()["outcome"] == "EVIDENCE_NOT_FOUND"
    assert flow.c.verify(flow.evidence["id"], flow.pdf).json()["outcome"] == "EVIDENCE_NOT_FOUND"
    assert flow.b.verify(flow.private["id"], flow.pdf).json()["outcome"] == "EVIDENCE_NOT_FOUND"


def test_verification_lands_on_the_shared_timeline(flow, registry, outbox):
    outbox(registry)
    flow.b.verify(flow.evidence["id"], flow.pdf)
    events = flow.a.c.get(f"/api/incidents/{flow.incident_id}/timeline").json()["events"]
    verified = [e for e in events if e["event_type"] == "evidence.verification_performed"]
    assert verified and verified[-1]["payload"]["outcome"] == "INTEGRITY_CONFIRMED"
    assert verified[-1]["organization_name"] == "Org Bravo"


def test_recipient_download_is_visible_to_the_owner(flow):
    vid = flow.evidence["latest_version"]["id"]
    r = flow.b.c.get(f"/api/evidence/{flow.evidence['id']}/versions/{vid}/download")
    assert r.status_code == 200 and r.content == flow.pdf
    events = flow.a.c.get(f"/api/incidents/{flow.incident_id}/timeline").json()["events"]
    assert any(e["event_type"] == "evidence.accessed" and e["organization_name"] == "Org Bravo" for e in events)


def test_search_input_is_treated_as_data_not_as_sql_or_wildcards(flow):
    for q in ("'; DROP TABLE incidents; --", "%", "_", "\\"):
        r = flow.a.c.get("/api/incidents", params={"q": q})
        assert r.status_code == 200 and r.json()["total"] == 0, q
        assert flow.a.c.get("/api/evidence", params={"q": q}).status_code == 200
    assert flow.a.c.get("/api/incidents").json()["total"] == 1
