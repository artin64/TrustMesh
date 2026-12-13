"""Acknowledgments by the notified organization.

* Receipt only: an acknowledgment never attests that the content is authentic.
* Append-only: every acknowledgment is a NEW chain event; earlier events are never modified.
* Cryptographic reference: SHA-256 of the acknowledged version + hash of the timeline event that
  introduced it to the acknowledging organization + the hash of the acknowledgment's own event.
"""
from __future__ import annotations

import uuid
from typing import Any, Optional

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import Conflict, Forbidden, NotFound, Unprocessable
from app.core.incident_state import IncidentStatus as S, InvalidTransition, Side, validate_transition
from app.models import Acknowledgment, Evidence, EvidenceEvent, EvidenceVersion, Incident, Organization, User
from app.modules.audit.service import incident_events, record_audit, record_incident_event
from app.modules.auth.service import AuthContext
from app.modules.incidents.access import evidence_visible
from app.modules.incidents.service import get_visible, org_names
from app.modules.notifications.service import notify, org_recipients
from app.modules.registry.service import enqueue_checkpoint
from app.schemas import AckIn

OPEN_STATUSES = (S.NOTIFIED.value, S.ACKNOWLEDGED.value, S.IN_PROGRESS.value)


def _reference_event(db: Session, inc: Incident, ev: Evidence, version: EvidenceVersion) -> Optional[EvidenceEvent]:
    """The newest event visible to BOTH organizations that introduced this evidence/version."""
    for e in reversed(incident_events(db, inc.id)):
        if e.payload.get("visibility") != "both":
            continue
        if e.event_type == "evidence.version_added" and e.object_id == str(version.id):
            return e
        if e.event_type == "evidence.shared" and e.payload.get("evidence_id") == str(ev.id):
            return e
    return None


def create_acknowledgment(db: Session, settings: Settings, ctx: AuthContext, incident_id: uuid.UUID, data: AckIn) -> dict:
    inc, side = get_visible(db, ctx.org_id, incident_id, for_update=True)
    if side is not Side.RECIPIENT:
        raise Forbidden("Only the notified organization can acknowledge, reject or comment.", code="not_recipient")
    if inc.status == S.CLOSED.value:
        raise Conflict("Closed incidents cannot be changed.", code="incident_closed")
    if data.action in ("rejected", "commented") and not data.comment:
        raise Unprocessable("A comment is required for this action.", code="comment_required")

    ev = version = None
    if data.evidence_id or data.evidence_version_id:
        if data.evidence_version_id:
            version = db.get(EvidenceVersion, data.evidence_version_id)
            ev = db.get(Evidence, version.evidence_id) if version else None
        else:
            ev = db.get(Evidence, data.evidence_id)
            version = db.scalar(select(EvidenceVersion).where(EvidenceVersion.evidence_id == ev.id)
                                .order_by(EvidenceVersion.version_number.desc()).limit(1)) if ev else None
        if ev is None or version is None or ev.incident_id != inc.id or not evidence_visible(ev, inc, ctx.org_id) \
                or (data.evidence_id and ev.id != data.evidence_id):
            raise NotFound("Evidence not found.")
        if ev.owner_organization_id == ctx.org_id:
            raise Unprocessable("You cannot acknowledge your own evidence.", code="own_evidence")

    sha = version.sha256 if version else None
    ref_event = _reference_event(db, inc, ev, version) if version else None
    ack_id = uuid.uuid4()
    event = record_incident_event(
        db, inc.id, event_type=f"acknowledgment.{data.action}", actor_user_id=ctx.user.id, organization_id=ctx.org_id,
        object_type="acknowledgment", object_id=ack_id, visibility="both",
        payload={"acknowledgment_id": ack_id, "action": data.action, "scope": "receipt_only", "comment": data.comment,
                 "evidence_id": ev.id if ev else None, "evidence_version_id": version.id if version else None,
                 "evidence_sha256": sha, "referenced_event_hash": ref_event.event_hash if ref_event else None})
    ack = Acknowledgment(id=ack_id, incident_id=inc.id, evidence_id=ev.id if ev else None,
                         evidence_version_id=version.id if version else None, organization_id=ctx.org_id,
                         user_id=ctx.user.id, action=data.action, comment=data.comment, evidence_sha256=sha,
                         referenced_event_hash=ref_event.event_hash if ref_event else None, event_id=event.id)
    db.add(ack)
    db.flush()
    if data.action == "acknowledged" and inc.status == S.NOTIFIED.value:
        try:
            validate_transition(inc.status, S.ACKNOWLEDGED, Side.RECIPIENT)
        except InvalidTransition as exc:  # defensive: cannot happen while the state machine is consistent
            raise Conflict(exc.message, code="invalid_transition")
        inc.status, inc.acknowledged_at = S.ACKNOWLEDGED.value, utcnow()
        record_incident_event(db, inc.id, event_type="incident.status_changed", actor_user_id=ctx.user.id,
                              organization_id=ctx.org_id, object_type="incident", object_id=inc.id,
                              payload={"from": S.NOTIFIED.value, "to": S.ACKNOWLEDGED.value, "caused_by": ack_id})
    enqueue_checkpoint(db, org_id=ctx.org_id, incident=inc)  # anchor the head, including this acknowledgment
    org = db.get(Organization, ctx.org_id)
    notify(db, settings, org_recipients(db, inc.reporting_organization_id), org_id=inc.reporting_organization_id,
           kind=f"acknowledgment.{data.action}", title=f"{org.name}: {data.action} on incident {inc.reference}",
           body=data.comment, object_type="incident", object_id=inc.id, email=True)
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type=f"acknowledgment.{data.action}",
                 object_type="acknowledgment", object_id=ack_id, ip=ctx.ip, payload={"incident_id": inc.id})
    db.commit()
    return ack_out(db, [ack])[0]


def ack_out(db: Session, rows: list[Acknowledgment]) -> list[dict]:
    if not rows:
        return []
    users = {u.id: u.full_name for u in db.scalars(select(User).where(User.id.in_({a.user_id for a in rows}))).all()}
    names = org_names(db, {a.organization_id for a in rows})
    incs = {i.id: i for i in db.scalars(select(Incident).where(Incident.id.in_({a.incident_id for a in rows}))).all()}
    evs = {e.id: e for e in db.scalars(select(Evidence).where(Evidence.id.in_({a.evidence_id for a in rows if a.evidence_id}))).all()} \
        if any(a.evidence_id for a in rows) else {}
    vers = {v.id: v for v in db.scalars(select(EvidenceVersion).where(
        EvidenceVersion.id.in_({a.evidence_version_id for a in rows if a.evidence_version_id}))).all()} \
        if any(a.evidence_version_id for a in rows) else {}
    hashes = {e.id: e.event_hash for e in db.scalars(select(EvidenceEvent).where(EvidenceEvent.id.in_({a.event_id for a in rows}))).all()}
    out = []
    for a in rows:
        inc, ev, ver = incs.get(a.incident_id), evs.get(a.evidence_id), vers.get(a.evidence_version_id)
        out.append({
            "id": a.id, "incident_id": a.incident_id, "incident_reference": inc.reference if inc else None,
            "incident_title": inc.title if inc else None, "action": a.action, "comment": a.comment,
            "scope": "receipt_only", "organization": {"id": a.organization_id, "name": names.get(a.organization_id)},
            "user": {"id": a.user_id, "name": users.get(a.user_id)}, "created_at": a.created_at,
            "evidence": ({"id": ev.id, "title": ev.title, "version_number": ver.version_number if ver else None}
                         if ev else None),
            "cryptographic_reference": {"evidence_sha256": a.evidence_sha256, "referenced_event_hash": a.referenced_event_hash,
                                        "event_id": a.event_id, "event_hash": hashes.get(a.event_id)},
        })
    return out


def list_pending(db: Session, ctx: AuthContext) -> dict:
    me = ctx.org_id
    incs = db.scalars(select(Incident).where(Incident.notified_organization_id == me, Incident.status.in_(OPEN_STATUSES))
                      .order_by(Incident.created_at.desc())).all()
    if not incs:
        return {"incidents": [], "evidence": []}
    names = org_names(db, {i.reporting_organization_id for i in incs})
    by_id = {i.id: i for i in incs}
    evs = db.scalars(select(Evidence).where(Evidence.incident_id.in_(list(by_id)), Evidence.visibility == "shared",
                                            Evidence.owner_organization_id != me)).all()
    versions = db.scalars(select(EvidenceVersion).where(EvidenceVersion.evidence_id.in_([e.id for e in evs]))
                          .order_by(EvidenceVersion.version_number)).all() if evs else []
    done = {a for (a,) in db.execute(select(Acknowledgment.evidence_version_id).where(
        Acknowledgment.organization_id == me, Acknowledgment.action.in_(("acknowledged", "rejected")),
        Acknowledgment.evidence_version_id.is_not(None))).all()}
    ev_by_id = {e.id: e for e in evs}
    inc_item = lambda i: {"id": i.id, "reference": i.reference, "title": i.title, "severity": i.severity, "status": i.status,
                          "reporting_organization": names.get(i.reporting_organization_id), "notified_at": i.notified_at}
    return {
        "incidents": [inc_item(i) for i in incs if i.status == S.NOTIFIED.value],
        "evidence": [{"incident": inc_item(by_id[ev_by_id[v.evidence_id].incident_id]),
                      "evidence_id": v.evidence_id, "evidence_title": ev_by_id[v.evidence_id].title,
                      "version_id": v.id, "version_number": v.version_number, "sha256": v.sha256,
                      "filename": v.original_filename, "created_at": v.created_at}
                     for v in versions if v.id not in done],
    }


def list_history(db: Session, ctx: AuthContext, page: int, page_size: int, incident_id: Optional[uuid.UUID] = None):
    me = ctx.org_id
    cond = or_(Acknowledgment.organization_id == me, Incident.reporting_organization_id == me)
    if incident_id is not None:
        cond = and_(cond, Acknowledgment.incident_id == incident_id)
    base = select(Acknowledgment).join(Incident, Incident.id == Acknowledgment.incident_id).where(cond)
    total = db.scalar(select(func.count()).select_from(Acknowledgment).join(
        Incident, Incident.id == Acknowledgment.incident_id).where(cond)) or 0
    rows = db.scalars(base.order_by(Acknowledgment.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    return ack_out(db, list(rows)), total
