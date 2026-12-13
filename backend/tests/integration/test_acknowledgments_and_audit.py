import pytest
from sqlalchemy import text

from tests.integration.conftest import make_pdf


def timeline(actor, iid):
    return actor.c.get(f"/api/incidents/{iid}/timeline").json()


def ack(actor, iid, **body):
    return actor.c.post(f"/api/incidents/{iid}/acknowledgments", json=body)


def test_acknowledgment_is_a_new_event_and_never_edits_an_old_one(flow):
    before = {e["id"]: e["event_hash"] for e in timeline(flow.a, flow.incident_id)["events"]}
    r = ack(flow.b, flow.incident_id, action="acknowledged", comment="Received, triaging.")
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["scope"] == "receipt_only" and a["comment"] == "Received, triaging."
    after = timeline(flow.a, flow.incident_id)
    by_id = {e["id"]: e for e in after["events"]}
    assert all(by_id[i]["event_hash"] == h for i, h in before.items()), "earlier events are untouched"
    new = [e for e in after["events"] if e["id"] not in before]
    assert {e["event_type"] for e in new} >= {"acknowledgment.acknowledged", "incident.status_changed"}
    ack_event = next(e for e in new if e["event_type"] == "acknowledgment.acknowledged")
    assert ack_event["event_hash"] == a["cryptographic_reference"]["event_hash"]
    assert ack_event["organization_name"] == "Org Bravo" and ack_event["payload"]["scope"] == "receipt_only"
    assert flow.a.c.get(f"/api/incidents/{flow.incident_id}").json()["status"] == "acknowledged"
    assert after["chain"]["ok"] is True


def test_evidence_acknowledgment_records_the_exact_hash_it_refers_to(flow):
    ev = flow.evidence
    r = ack(flow.b, flow.incident_id, action="acknowledged", evidence_id=ev["id"])
    ref = r.json()["cryptographic_reference"]
    assert ref["evidence_sha256"] == ev["latest_version"]["sha256"] and ref["referenced_event_hash"]
    for actor in (flow.a, flow.b):
        assert any(i["id"] == r.json()["id"] for i in actor.c.get("/api/acknowledgments").json()["items"])
    pending = flow.b.c.get("/api/acknowledgments/pending").json()
    assert not any(p["evidence_id"] == ev["id"] for p in pending["evidence"])


def test_pending_list_shows_what_still_needs_a_decision(flow):
    pending = flow.b.c.get("/api/acknowledgments/pending").json()
    assert [i["id"] for i in pending["incidents"]] == [flow.incident_id]
    assert [p["evidence_id"] for p in pending["evidence"]] == [flow.evidence["id"]]
    assert flow.a.c.get("/api/acknowledgments/pending").json() == {"incidents": [], "evidence": []}


def test_rejection_and_comment_require_a_comment_and_do_not_acknowledge(flow):
    assert ack(flow.b, flow.incident_id, action="rejected").status_code == 422
    assert ack(flow.b, flow.incident_id, action="commented").status_code == 422
    assert ack(flow.b, flow.incident_id, action="rejected", comment="Not our system.").status_code == 201
    assert ack(flow.b, flow.incident_id, action="commented", comment="Please resend the log.").status_code == 201
    assert flow.a.c.get(f"/api/incidents/{flow.incident_id}").json()["status"] == "notified"


def test_only_the_notified_organization_may_acknowledge(flow):
    assert ack(flow.a, flow.incident_id, action="acknowledged").status_code == 403
    assert ack(flow.c, flow.incident_id, action="acknowledged").status_code == 404
    assert ack(flow.b, flow.incident_id, action="acknowledged", evidence_id=flow.private["id"]).status_code == 404
    assert ack(flow.b, flow.incident_id, action="bogus").status_code == 422


def test_recipient_can_add_supplementary_evidence_visible_to_the_reporter(flow):
    r = flow.b.upload(flow.incident_id, make_pdf(), title="Our containment log")
    assert r.status_code == 201 and r.json()["visibility"] == "shared"
    titles = [i["title"] for i in flow.a.c.get(f"/api/incidents/{flow.incident_id}/evidence").json()["items"]]
    assert "Our containment log" in titles


def test_incident_state_machine_is_enforced_through_the_api(flow):
    a, b, iid = flow.a, flow.b, flow.incident_id
    move = lambda actor, to: actor.c.post(f"/api/incidents/{iid}/transition", json={"to_status": to})
    assert move(b, "resolved").status_code == 409
    assert move(a, "in_progress").status_code == 409, "cannot start before acknowledgment"
    assert ack(b, iid, action="acknowledged").status_code == 201
    assert move(b, "in_progress").status_code == 200
    assert move(b, "resolved").status_code == 200
    assert move(b, "closed").status_code == 409, "only the reporting organization closes"
    assert a.c.post(f"/api/incidents/{iid}/report").status_code == 409
    assert move(a, "closed").status_code == 200
    assert move(a, "in_progress").status_code == 409, "closed is terminal"
    assert a.upload(iid, make_pdf()).status_code == 409
    assert ack(b, iid, action="commented", comment="late").status_code == 409


def test_only_drafts_can_be_edited_and_only_by_the_reporter(flow):
    assert flow.a.c.patch(f"/api/incidents/{flow.incident_id}", json={"title": "Changed title"}).status_code == 409
    assert flow.b.c.patch(f"/api/incidents/{flow.incident_id}", json={"title": "Changed title"}).status_code == 409


def test_reporting_requires_a_recipient_and_not_yourself(world, registry):
    iid = world.a.c.post("/api/incidents", json={"title": "No recipient yet"}).json()["id"]
    assert world.a.c.post(f"/api/incidents/{iid}/report").status_code == 422
    r = world.a.c.post("/api/incidents", json={"title": "Self notify", "notified_organization_id": world.a.org_id})
    assert r.status_code == 422


def test_recipient_is_notified_in_app_and_can_mark_it_read(flow):
    n = flow.b.c.get("/api/notifications").json()
    assert n["unread_count"] >= 1 and any(i["kind"] == "incident.notified" for i in n["items"])
    first = n["items"][0]
    assert flow.b.c.post(f"/api/notifications/{first['id']}/read").status_code == 204
    assert flow.a.c.post(f"/api/notifications/{first['id']}/read").status_code == 404, "not someone else's notification"
    assert flow.b.c.post("/api/notifications/read-all").status_code == 204
    assert flow.b.c.get("/api/notifications").json()["unread_count"] == 0


def test_dashboard_reports_only_real_numbers(flow, registry, outbox):
    d0 = flow.a.c.get("/api/dashboard").json()
    assert d0["incidents"]["total"] == 1 and d0["evidence"]["owned"] == 2
    assert d0["evidence"]["registered"] == 0 and d0["evidence"]["verified"] == 0
    assert d0["handovers"] == {"total": 0, "outgoing": 0, "incoming": 0,
                                "signed_commitments": 0, "awaiting_receiver": 0,
                                "by_status": {"draft": 0, "pending_registry": 0, "pending_acknowledgment": 0,
                                              "receipt_pending_registry": 0, "accepted": 0, "rejected": 0,
                                              "verification_incomplete": 0, "revoked": 0}}
    assert d0["recent_exchange_activity"] == []
    assert d0["registry"]["blockchain_configured"] is False
    assert d0["registry"]["last_readback_verified_at"] is None
    outbox(registry)
    assert flow.b.verify(flow.evidence["id"], flow.pdf).json()["outcome"] == "INTEGRITY_CONFIRMED"
    d1, db_ = flow.a.c.get("/api/dashboard").json(), flow.b.c.get("/api/dashboard").json()
    assert d1["evidence"]["registered"] == 2 and d1["evidence"]["verified"] == 0
    assert db_["evidence"]["verified"] == 1 and db_["pending_acknowledgments"]["total"] == 2
    assert db_["incidents"]["total"] == 1 and db_["recent_activity"]


def test_audit_log_is_chained_per_organization(flow):
    r = flow.a.c.get("/api/audit/verify").json()
    assert r["ok"] is True and r["checked"] >= 5
    types = {i["event_type"] for i in flow.a.c.get("/api/audit/logs", params={"page_size": 200}).json()["items"]}
    assert {"organization.created", "incident.created", "evidence.uploaded", "evidence.shared", "incident.reported"} <= types
    b_types = {i["event_type"] for i in flow.b.c.get("/api/audit/logs", params={"page_size": 200}).json()["items"]}
    assert "incident.reported" not in b_types


def test_edited_history_is_detected_and_the_database_refuses_ordinary_edits(flow, database):
    iid = flow.incident_id
    assert flow.a.c.get(f"/api/incidents/{iid}/verify-chain").json()["ok"] is True
    with pytest.raises(Exception):
        with database.begin() as conn:
            conn.execute(text("UPDATE evidence_events SET event_type = 'x' WHERE seq = 2"))
    with database.begin() as conn:  # an attacker who removes the guard
        conn.execute(text("DROP TRIGGER evidence_events_no_update"))
        conn.execute(text("UPDATE evidence_events SET event_type = 'tampered' WHERE seq = 2"))
    res = flow.a.c.get(f"/api/incidents/{iid}/verify-chain").json()
    assert res["ok"] is False and res["error_code"] == "event_hash_mismatch" and res["error_seq"] == 2
    assert timeline(flow.b, iid)["chain"]["ok"] is False


def test_tail_truncation_is_caught_by_the_registry_anchor(flow, registry, outbox, database):
    outbox(registry)  # registers the evidence AND the chain checkpoint created when the incident was reported
    iid = flow.incident_id
    key = f"incident:{iid}"
    with database.begin() as conn:
        conn.execute(text("DROP TRIGGER evidence_events_no_delete"))
        head = conn.execute(text("SELECT max(seq) FROM evidence_events WHERE chain_key = :k"), {"k": key}).scalar()
        conn.execute(text("DELETE FROM evidence_events WHERE chain_key = :k AND seq = :s"), {"k": key, "s": head})
    assert flow.a.c.get(f"/api/incidents/{iid}/verify-chain").json()["ok"] is True, "the chain alone cannot see this"
    deep = flow.a.c.get(f"/api/incidents/{iid}/verify-chain", params={"deep": "true"}).json()
    assert deep["ok"] is False and deep["error_code"] == "chain_shorter_than_anchor"
    assert deep["anchors_source"] == "registry"
