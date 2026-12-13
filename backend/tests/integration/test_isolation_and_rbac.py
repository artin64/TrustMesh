import uuid

from fastapi.testclient import TestClient

from app.main import app
from tests.integration.conftest import Actor, make_pdf


def invite_and_join(admin, email, role):
    r = admin.c.post("/api/invitations", json={"email": email, "role": role})
    assert r.status_code == 201, r.text
    token = r.json()["accept_url"].split("token=")[1]
    member = Actor(email, "Member " + role, "unused")
    member.signup(role_owner=False)
    assert member.c.post("/api/invitations/accept", json={"token": token}).status_code == 200
    member.login()
    return member


def test_unrelated_organization_sees_nothing(flow):
    c, iid, ev = flow.c.c, flow.incident_id, flow.evidence
    vid = ev["latest_version"]["id"]
    for path in (f"/api/incidents/{iid}", f"/api/incidents/{iid}/evidence", f"/api/incidents/{iid}/timeline",
                 f"/api/incidents/{iid}/verify-chain", f"/api/evidence/{ev['id']}",
                 f"/api/evidence/{ev['id']}/versions/{vid}/download"):
        assert c.get(path).status_code == 404, path
    assert c.get("/api/incidents").json()["total"] == 0
    assert c.get("/api/evidence").json()["total"] == 0
    assert c.post(f"/api/incidents/{iid}/acknowledgments", json={"action": "acknowledged"}).status_code == 404
    assert flow.c.upload(iid, make_pdf()).status_code == 404


def test_recipient_sees_shared_evidence_but_never_private_evidence(flow):
    items = flow.b.c.get(f"/api/incidents/{flow.incident_id}/evidence").json()["items"]
    ids = {i["id"] for i in items}
    assert flow.evidence["id"] in ids and flow.private["id"] not in ids
    pv = flow.private["latest_version"]["id"]
    assert flow.b.c.get(f"/api/evidence/{flow.private['id']}").status_code == 404
    assert flow.b.c.get(f"/api/evidence/{flow.private['id']}/versions/{pv}/download").status_code == 404
    assert flow.b.c.post(f"/api/evidence/{flow.private['id']}/share").status_code == 404
    assert flow.b.c.post(f"/api/evidence/{flow.evidence['id']}/share").status_code == 403, "visible, but not the owner"
    assert flow.b.upload(flow.incident_id, make_pdf(), evidence_id=flow.evidence["id"]).status_code == 403


def test_recipient_cannot_see_a_draft_incident(world, registry):
    b_org = world.a.c.get("/api/organizations/lookup", params={"slug": "org-bravo"}).json()
    inc = world.a.c.post("/api/incidents", json={"title": "Draft only", "notified_organization_id": b_org["id"]}).json()
    assert world.b.c.get(f"/api/incidents/{inc['id']}").status_code == 404
    assert world.b.c.get("/api/incidents").json()["total"] == 0


def test_timeline_hides_events_private_to_the_other_organization(flow):
    tl_b = flow.b.c.get(f"/api/incidents/{flow.incident_id}/timeline").json()
    assert tl_b["hidden_events"] > 0
    assert all(e["payload"].get("evidence_id") != flow.private["id"] for e in tl_b["events"])
    assert tl_b["chain"]["ok"] is True
    assert flow.a.c.get(f"/api/incidents/{flow.incident_id}/timeline").json()["hidden_events"] == 0


def test_organization_lookup_is_exact_and_never_returns_self(world):
    assert world.a.c.get("/api/organizations/lookup", params={"slug": "org-alpha"}).status_code == 404
    assert world.a.c.get("/api/organizations/lookup", params={"slug": "org-br"}).status_code == 404
    assert world.a.c.get("/api/organizations/lookup", params={"slug": "ORG-BRAVO"}).status_code == 200


def test_viewer_is_read_only(flow):
    viewer = invite_and_join(flow.a, "viewer@example.com", "viewer")
    vid = flow.evidence["latest_version"]["id"]
    assert viewer.c.get(f"/api/incidents/{flow.incident_id}").status_code == 200
    assert viewer.upload(flow.incident_id, make_pdf()).status_code == 403
    assert viewer.c.post("/api/incidents", json={"title": "Not allowed"}).status_code == 403
    assert viewer.c.post(f"/api/evidence/{flow.evidence['id']}/share").status_code == 403
    assert viewer.c.get(f"/api/evidence/{flow.evidence['id']}/versions/{vid}/download").status_code == 403
    assert viewer.c.get("/api/audit/logs").status_code == 403
    assert viewer.c.post("/api/invitations", json={"email": "x@example.com", "role": "viewer"}).status_code == 403
    assert viewer.verify(flow.evidence["id"], flow.pdf).status_code == 200, "verification is read-only"


def test_auditor_reads_the_audit_trail_but_cannot_change_or_download(flow):
    auditor = invite_and_join(flow.a, "auditor@example.com", "auditor")
    vid = flow.evidence["latest_version"]["id"]
    assert auditor.c.get("/api/audit/logs").status_code == 200
    assert auditor.c.get("/api/audit/verify").json()["ok"] is True
    assert auditor.c.post("/api/incidents", json={"title": "Not allowed"}).status_code == 403
    assert auditor.c.get(f"/api/evidence/{flow.evidence['id']}/versions/{vid}/download").status_code == 403


def test_analyst_works_with_incidents_but_cannot_administer(flow):
    analyst = invite_and_join(flow.a, "analyst@example.com", "security_analyst")
    assert analyst.upload(flow.incident_id, make_pdf(), title="Extra capture").status_code == 201
    assert analyst.c.get("/api/members").status_code == 200
    me = next(m for m in analyst.c.get("/api/members").json()["items"] if m["is_self"])
    assert analyst.c.patch(f"/api/members/{me['id']}", json={"role": "owner"}).status_code == 403
    assert analyst.c.post("/api/invitations", json={"email": "y@example.com", "role": "viewer"}).status_code == 403
    assert analyst.c.get("/api/audit/logs").status_code == 403


def test_admin_cannot_grant_or_touch_owner_role(flow):
    admin = invite_and_join(flow.a, "secadmin@example.com", "security_admin")
    assert admin.c.post("/api/invitations", json={"email": "x@example.com", "role": "owner"}).status_code == 403
    assert admin.c.post("/api/invitations", json={"email": "x@example.com", "role": "security_admin"}).status_code == 403
    owner = next(m for m in admin.c.get("/api/members").json()["items"] if m["email"] == flow.a.email)
    assert admin.c.patch(f"/api/members/{owner['id']}", json={"role": "viewer"}).status_code == 403
    assert admin.c.delete(f"/api/members/{owner['id']}").status_code == 403
    assert admin.c.patch("/api/organizations/current", json={"name": "Hijacked"}).status_code == 403


def test_last_owner_cannot_be_removed_or_demoted(world):
    me = next(m for m in world.a.c.get("/api/members").json()["items"] if m["is_self"])
    assert world.a.c.patch(f"/api/members/{me['id']}", json={"role": "viewer"}).status_code == 409
    assert world.a.c.delete(f"/api/members/{me['id']}").status_code == 409


def test_removed_member_loses_access_immediately(flow):
    analyst = invite_and_join(flow.a, "temp@example.com", "security_analyst")
    assert analyst.c.get("/api/incidents").status_code == 200
    m = next(m for m in flow.a.c.get("/api/members").json()["items"] if m["email"] == "temp@example.com")
    assert flow.a.c.delete(f"/api/members/{m['id']}").status_code == 204
    r = analyst.c.get("/api/incidents")
    assert r.status_code == 409 and r.json()["error"]["code"] == "no_active_organization"


def test_invitation_is_single_use_and_bound_to_the_invited_address(world):
    r = world.a.c.post("/api/invitations", json={"email": "invitee@example.com", "role": "viewer"})
    token = r.json()["accept_url"].split("token=")[1]
    assert world.b.c.post("/api/invitations/accept", json={"token": token}).status_code == 404, "wrong account"
    invitee = Actor("invitee@example.com", "Invitee", "unused")
    invitee.signup(role_owner=False)
    assert invitee.c.post("/api/invitations/accept", json={"token": token}).status_code == 200
    assert invitee.c.post("/api/invitations/accept", json={"token": token}).status_code == 404
    assert world.a.c.post("/api/invitations/accept", json={"token": "x" * 40}).status_code == 404


def test_declined_and_revoked_invitations_cannot_be_used(world):
    r1 = world.a.c.post("/api/invitations", json={"email": "d1@example.com", "role": "viewer"})
    t1 = r1.json()["accept_url"].split("token=")[1]
    d1 = Actor("d1@example.com", "D One", "unused")
    d1.signup(role_owner=False)
    assert d1.c.post("/api/invitations/decline", json={"token": t1}).status_code == 204
    assert d1.c.post("/api/invitations/accept", json={"token": t1}).status_code == 404
    r2 = world.a.c.post("/api/invitations", json={"email": "d2@example.com", "role": "viewer"})
    t2 = r2.json()["accept_url"].split("token=")[1]
    assert world.a.c.delete(f"/api/invitations/{r2.json()['id']}").status_code == 204
    d2 = Actor("d2@example.com", "D Two", "unused")
    d2.signup(role_owner=False)
    assert d2.c.post("/api/invitations/accept", json={"token": t2}).status_code == 404


def test_random_identifiers_never_leak_existence(flow):
    for path in (f"/api/incidents/{uuid.uuid4()}", f"/api/evidence/{uuid.uuid4()}"):
        assert flow.a.c.get(path).status_code == 404
