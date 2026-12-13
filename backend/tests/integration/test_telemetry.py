import hashlib
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.core.db import get_session_factory
from app.models import EvidenceVersion, TelemetryEvent, TelemetryEventEvidenceLink, TelemetryEventIncidentLink
from app.main import app


def _sensor(actor, *, name="edge-sensor", mode="SYNTHETIC"):
    response = actor.c.post("/api/telemetry/sensors", json={"display_name": name, "ingestion_mode": mode})
    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    payload = response.json()
    assert payload["credential_display"] == "shown_once"
    return payload


def _eve(*, timestamp="2026-12-08T12:34:56.123Z", event_type="alert", extra=b""):
    return (b'{"timestamp":"' + timestamp.encode() + b'","flow_id":42,"event_type":"' + event_type.encode() +
            b'","src_ip":"192.0.2.10","src_port":51514,"dest_ip":"198.51.100.20",'
            b'"dest_port":443,"proto":"TCP","alert":{"signature":"Suspicious test signature",'
            b'"signature_id":90001,"category":"Potentially Bad Traffic","severity":2}' + extra + b'}')


def _ingest(sensor, body, *, content_type="application/x-ndjson", token=None):
    headers = {"Authorization": f"Bearer {token or sensor['credential']}", "Content-Type": content_type}
    return TestClient(app).post("/api/telemetry/ingest", content=body, headers=headers)


def test_sensor_ingestion_is_authenticated_idempotent_and_tenant_scoped(world):
    sensor = _sensor(world.a)
    raw = _eve(extra=b',"organization_id":"' + world.b.org_id.encode() + b'"')
    first = _ingest(sensor, raw + b"\n")
    assert first.status_code == 200, first.text
    assert first.json()["accepted"] == 1 and first.json()["duplicates"] == 0
    event_id = first.json()["items"][0]["id"]
    expected_digest = hashlib.sha256(raw).hexdigest()

    duplicate = _ingest(sensor, raw + b"\n")
    assert duplicate.status_code == 200
    assert duplicate.json()["accepted"] == 0 and duplicate.json()["duplicates"] == 1
    assert duplicate.json()["items"][0]["id"] == event_id

    detail = world.a.c.get(f"/api/telemetry/events/{event_id}")
    assert detail.status_code == 200
    assert detail.json()["source_digest"] == expected_digest
    assert detail.json()["ingestion_mode"] == "SYNTHETIC"
    assert detail.json()["signature_id"] == 90001 and detail.json()["engine_severity"] == 2
    raw_response = world.a.c.get(f"/api/telemetry/events/{event_id}/raw")
    assert raw_response.content == raw
    assert raw_response.headers["x-source-sha256"] == expected_digest

    sensors = world.a.c.get("/api/telemetry/sensors").json()["items"]
    assert sensors[0]["event_count"] == 1 and sensors[0]["state"] == "SYNTHETIC"
    assert world.b.c.get("/api/telemetry/events").json()["total"] == 0
    assert world.b.c.get(f"/api/telemetry/events/{event_id}").status_code == 404
    assert world.b.c.get(f"/api/telemetry/events/{event_id}/raw").status_code == 404

    # Caller-supplied tenant metadata is preserved as source text but never sets ownership.
    assert detail.json()["sensor_id"] == sensor["id"]
    assert world.b.c.get("/api/telemetry/events").json()["total"] == 0
    audit = world.a.c.get("/api/audit/logs", params={"event_type": "telemetry.events_ingested"})
    assert audit.status_code == 200 and len(audit.json()["items"]) == 1

    unauthorized = TestClient(app).post("/api/telemetry/ingest", content=raw,
                                         headers={"Content-Type": "application/json"})
    assert unauthorized.status_code == 401
    wrong = _ingest(sensor, raw, token="tm_sens_" + uuid.uuid4().hex + "." + "x" * 43,
                    content_type="application/json")
    assert wrong.status_code == 401
    unsupported = _ingest(sensor, raw, content_type="text/plain")
    assert unsupported.status_code == 415

    malformed_batch = _ingest(sensor, raw + b"\n{not-json}\n")
    assert malformed_batch.status_code == 422
    naive_time = _ingest(sensor, _eve(timestamp="2026-12-08T12:34:56"), content_type="application/json")
    assert naive_time.status_code == 422
    oversized_record = _ingest(sensor, _eve(extra=b',"padding":"' + b"x" * (65 * 1024) + b'"'),
                               content_type="application/json")
    assert oversized_record.status_code == 422
    assert world.a.c.get("/api/telemetry/events").json()["total"] == 1

    rotated = world.a.c.post(f"/api/telemetry/sensors/{sensor['id']}/rotate-credential")
    assert rotated.status_code == 200 and rotated.json()["credential_version"] == 2
    assert rotated.headers["cache-control"] == "no-store"
    assert rotated.headers["pragma"] == "no-cache"
    assert _ingest(sensor, raw, content_type="application/json").status_code == 401
    heartbeat = TestClient(app).post("/api/telemetry/heartbeat",
        headers={"Authorization": f"Bearer {rotated.json()['credential']}"})
    assert heartbeat.status_code == 200 and heartbeat.json()["state"] == "SYNTHETIC"
    revoked = world.a.c.post(f"/api/telemetry/sensors/{sensor['id']}/revoke")
    assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"
    assert _ingest(rotated.json(), raw, content_type="application/json").status_code == 401

    # Raw records cannot be altered or deleted after ingestion.
    with get_session_factory()() as db:
        row = db.get(TelemetryEvent, uuid.UUID(event_id))
        row.raw_record = row.raw_record + b" "
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
        else:
            raise AssertionError("append-only trigger did not reject raw event modification")


def test_observation_to_evidence_capsule_slice_reuses_existing_modules(world, no_registry):
    sensor = _sensor(world.a, name="incident-response-sensor", mode="REPLAY")
    raw = _eve()
    ingested = _ingest(sensor, raw, content_type="application/json")
    assert ingested.status_code == 200, ingested.text
    event_id = ingested.json()["items"][0]["id"]

    incident = world.a.c.post("/api/incidents", json={"title": "Investigate network observation", "severity": "medium"})
    assert incident.status_code == 201, incident.text
    incident_id = incident.json()["id"]
    unlinked_preserve = world.a.c.post(f"/api/telemetry/events/{event_id}/preserve", json={"incident_id": incident_id})
    assert unlinked_preserve.status_code == 409

    linked = world.a.c.post(f"/api/telemetry/events/{event_id}/incidents", json={"incident_id": incident_id})
    assert linked.status_code == 200 and linked.json()["incidents"][0]["id"] == incident_id
    duplicate_link = world.a.c.post(f"/api/telemetry/events/{event_id}/incidents", json={"incident_id": incident_id})
    assert duplicate_link.status_code == 200
    assert world.b.c.post(f"/api/telemetry/events/{event_id}/incidents", json={"incident_id": incident_id}).status_code == 404
    foreign_incident = world.b.c.post("/api/incidents", json={"title": "Foreign tenant case"})
    assert foreign_incident.status_code == 201
    assert world.a.c.post(f"/api/telemetry/events/{event_id}/incidents",
                          json={"incident_id": foreign_incident.json()["id"]}).status_code == 404

    preserved = world.a.c.post(f"/api/telemetry/events/{event_id}/preserve", json={"incident_id": incident_id})
    assert preserved.status_code == 200, preserved.text
    result = preserved.json()
    version = result["evidence"]["latest_version"]
    assert result["source_digest"] == hashlib.sha256(raw).hexdigest()
    assert result["evidence_digest_matches"] is True
    assert version["sha256"] == result["source_digest"]
    downloaded = world.a.c.get(f"/api/evidence/{result['evidence']['id']}/versions/{version['id']}/download")
    assert downloaded.status_code == 200 and downloaded.content == raw

    # Retry is idempotent and does not mint a second evidence version.
    again = world.a.c.post(f"/api/telemetry/events/{event_id}/preserve", json={"incident_id": incident_id})
    assert again.status_code == 200 and again.json()["already_preserved"] is True
    with get_session_factory()() as db:
        assert db.scalar(select(func.count()).select_from(TelemetryEventIncidentLink)
                         .where(TelemetryEventIncidentLink.event_id == uuid.UUID(event_id))) == 1
        assert db.scalar(select(func.count()).select_from(TelemetryEventEvidenceLink)
                         .where(TelemetryEventEvidenceLink.event_id == uuid.UUID(event_id))) == 1
        assert db.scalar(select(func.count()).select_from(EvidenceVersion)
                         .where(EvidenceVersion.evidence_id == uuid.UUID(result["evidence"]["id"]))) == 1

    # The existing Capsule consumes the preserved immutable EvidenceVersion directly.
    capsule = world.a.c.post(f"/api/incidents/{incident_id}/capsules",
                             json={"title": "Network observation evidence", "description": "Preserved EVE source"})
    assert capsule.status_code == 201, capsule.text
    item = world.a.c.post(f"/api/capsules/{capsule.json()['id']}/items",
                          json={"evidence_version_id": version["id"]})
    assert item.status_code == 200, item.text
    sealed = world.a.c.post(f"/api/capsules/{capsule.json()['id']}/seal")
    assert sealed.status_code == 200, sealed.text
    assert sealed.json()["manifest"]["items"][0]["leaf"]["sha256"] == result["source_digest"]
    proof = world.a.c.get(f"/api/capsules/{capsule.json()['id']}/versions/1/proof/{version['id']}")
    assert proof.status_code == 200 and proof.json()["proof_valid"] is True
    assert sealed.json()["registry"]["status"] == "pending"
