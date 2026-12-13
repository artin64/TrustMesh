from __future__ import annotations

import secrets
import uuid
from typing import Any, Optional

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.core.chain import ChainVerification
from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import Conflict, NotFound, Unprocessable
from app.core.incident_state import IncidentStatus as S, InvalidTransition, Side, manual_targets, validate_transition
from app.models import Acknowledgment, Evidence, Incident, Organization, User
from app.modules.audit.service import incident_events, record_audit, record_incident_event, verify_incident_chain
from app.modules.auth.service import AuthContext
from app.modules.incidents.access import side_of
from app.modules.notifications.service import notify, org_recipients
from app.modules.registry.service import enqueue_checkpoint, fetch_anchors
from app.schemas import IncidentCreateIn, IncidentUpdateIn


def get_visible(db: Session, org_id: Optional[uuid.UUID], incident_id: uuid.UUID, *, for_update: bool = False):
    stmt = select(Incident).where(Incident.id == incident_id)
    if for_update:
        stmt = stmt.with_for_update()
    inc = db.scalar(stmt)
    side = side_of(inc, org_id) if inc is not None else None
    if inc is None or side is None:
        raise NotFound("Incident not found.")
    return inc, side


def _validate(current: Any, target: Any, side: Side, *, manual: bool = False) -> None:
    try:
        validate_transition(current, target, side, manual=manual)
    except InvalidTransition as exc:
        raise Conflict(exc.message, code="invalid_transition")


def _validate_notified(db: Session, own_org: uuid.UUID, notified_id: Optional[uuid.UUID]) -> Optional[uuid.UUID]:
    if notified_id is None:
        return None
    if notified_id == own_org:
        raise Unprocessable("You cannot notify your own organization.", code="self_notification")
    exists = db.scalar(select(Organization.id).where(Organization.id == notified_id, Organization.status == "active"))
    if exists is None:
        raise NotFound("The organization to notify was not found.", code="notified_organization_not_found")
    return notified_id


def _reference(db: Session) -> str:
    for _ in range(8):
        ref = f"INC-{utcnow().year}-{secrets.token_hex(3).upper()}"
        if db.scalar(select(Incident.id).where(Incident.reference == ref)) is None:
            return ref
    raise Conflict("Could not allocate an incident reference. Please retry.", code="reference_unavailable")


def create_incident(db: Session, ctx: AuthContext, data: IncidentCreateIn) -> Incident:
    notified = _validate_notified(db, ctx.org_id, data.notified_organization_id)
    inc = Incident(reference=_reference(db), title=data.title, description=data.description, severity=data.severity,
                   status=S.DRAFT.value, reporting_organization_id=ctx.org_id, notified_organization_id=notified,
                   created_by_user_id=ctx.user.id)
    db.add(inc)
    db.flush()
    record_incident_event(db, inc.id, event_type="incident.created", actor_user_id=ctx.user.id,
                          organization_id=ctx.org_id, object_type="incident", object_id=inc.id,
                          payload={"reference": inc.reference, "severity": inc.severity}, visibility="owner")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="incident.created",
                 object_type="incident", object_id=inc.id, ip=ctx.ip, payload={"reference": inc.reference})
    db.commit()
    return inc


def update_incident(db: Session, ctx: AuthContext, incident_id: uuid.UUID, data: IncidentUpdateIn) -> Incident:
    inc, side = get_visible(db, ctx.org_id, incident_id, for_update=True)
    if side is not Side.REPORTER or inc.status != S.DRAFT.value:
        raise Conflict("Only draft incidents can be edited, and only by the reporting organization.",
                       code="incident_not_editable")
    changed = []
    provided = data.model_fields_set
    for name in ("title", "description", "severity"):
        value = getattr(data, name)
        if name in provided and value is not None and value != getattr(inc, name):
            setattr(inc, name, value)
            changed.append(name)
    if "notified_organization_id" in provided:
        new = _validate_notified(db, ctx.org_id, data.notified_organization_id)
        if new != inc.notified_organization_id:
            inc.notified_organization_id = new
            changed.append("notified_organization_id")
    if changed:
        record_incident_event(db, inc.id, event_type="incident.updated", actor_user_id=ctx.user.id,
                              organization_id=ctx.org_id, object_type="incident", object_id=inc.id,
                              payload={"changed_fields": changed}, visibility="owner")
    db.commit()
    return inc


def report_incident(db: Session, settings: Settings, ctx: AuthContext, incident_id: uuid.UUID) -> Incident:
    """draft -> reported (by the reporter) and reported -> notified (by the system), as two events."""
    inc, side = get_visible(db, ctx.org_id, incident_id, for_update=True)
    _validate(inc.status, S.REPORTED, side)
    if inc.notified_organization_id is None:
        raise Unprocessable("Select the organization to notify before reporting.", code="notified_organization_required")
    now = utcnow()
    inc.status, inc.reported_at = S.REPORTED.value, now
    record_incident_event(db, inc.id, event_type="incident.status_changed", actor_user_id=ctx.user.id,
                          organization_id=ctx.org_id, object_type="incident", object_id=inc.id,
                          payload={"from": S.DRAFT.value, "to": S.REPORTED.value})
    _validate(inc.status, S.NOTIFIED, Side.SYSTEM)
    inc.status, inc.notified_at = S.NOTIFIED.value, utcnow()
    record_incident_event(db, inc.id, event_type="incident.status_changed", actor_user_id=None, organization_id=None,
                          object_type="incident", object_id=inc.id,
                          payload={"from": S.REPORTED.value, "to": S.NOTIFIED.value,
                                   "notified_organization_id": inc.notified_organization_id})
    enqueue_checkpoint(db, org_id=ctx.org_id, incident=inc)
    reporter = db.get(Organization, ctx.org_id)
    notify(db, settings, org_recipients(db, inc.notified_organization_id), org_id=inc.notified_organization_id,
           kind="incident.notified", title=f"New incident notification {inc.reference}",
           body=f"{reporter.name} reported a {inc.severity} severity incident: {inc.title}",
           object_type="incident", object_id=inc.id, email=True)
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="incident.reported",
                 object_type="incident", object_id=inc.id, ip=ctx.ip,
                 payload={"notified_organization_id": inc.notified_organization_id})
    db.commit()
    return inc


def transition_incident(db: Session, settings: Settings, ctx: AuthContext, incident_id: uuid.UUID, to_status: S,
                        comment: Optional[str]) -> Incident:
    inc, side = get_visible(db, ctx.org_id, incident_id, for_update=True)
    _validate(inc.status, to_status, side, manual=True)
    previous, now = inc.status, utcnow()
    inc.status = to_status.value
    if to_status is S.RESOLVED:
        inc.resolved_at = now
    elif to_status is S.CLOSED:
        inc.closed_at = now
    elif to_status is S.IN_PROGRESS and previous == S.RESOLVED.value:
        inc.resolved_at = None  # reopened
    payload: dict[str, Any] = {"from": previous, "to": to_status.value}
    if comment:
        payload["comment"] = comment
    record_incident_event(db, inc.id, event_type="incident.status_changed", actor_user_id=ctx.user.id,
                          organization_id=ctx.org_id, object_type="incident", object_id=inc.id, payload=payload)
    if to_status is S.CLOSED:
        enqueue_checkpoint(db, org_id=ctx.org_id, incident=inc)
    other = inc.notified_organization_id if side is Side.REPORTER else inc.reporting_organization_id
    notify(db, settings, org_recipients(db, other), org_id=other, kind="incident.status_changed",
           title=f"Incident {inc.reference} is now {to_status.value.replace('_', ' ')}", body=comment or "",
           object_type="incident", object_id=inc.id)
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="incident.status_changed",
                 object_type="incident", object_id=inc.id, ip=ctx.ip, payload={"from": previous, "to": to_status.value})
    db.commit()
    return inc


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_incidents(db: Session, ctx: AuthContext, *, role: Optional[str], status: Optional[str], q: Optional[str],
                   page: int, page_size: int):
    me = ctx.org_id
    reported = Incident.reporting_organization_id == me
    received = and_(Incident.notified_organization_id == me, Incident.status != S.DRAFT.value)
    cond: list[Any] = [or_(reported, received)]
    if role == "reported":
        cond.append(reported)
    elif role == "received":
        cond.append(received)
    if status:
        cond.append(Incident.status == status)
    if q:
        pattern = f"%{_escape_like(q.strip())}%"
        cond.append(or_(Incident.title.ilike(pattern, escape="\\"), Incident.reference.ilike(pattern, escape="\\")))
    total = db.scalar(select(func.count()).select_from(Incident).where(*cond)) or 0
    rows = db.scalars(select(Incident).where(*cond).order_by(Incident.created_at.desc())
                      .offset((page - 1) * page_size).limit(page_size)).all()
    return rows, total


def org_names(db: Session, ids: set) -> dict:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return {o.id: o.name for o in db.scalars(select(Organization).where(Organization.id.in_(ids))).all()}


def incident_out(inc: Incident, org_id: uuid.UUID, names: dict) -> dict:
    side = side_of(inc, org_id)
    return {
        "id": inc.id, "reference": inc.reference, "title": inc.title, "description": inc.description,
        "severity": inc.severity, "status": inc.status, "side": side.value if side else None,
        "reporting_organization": {"id": inc.reporting_organization_id, "name": names.get(inc.reporting_organization_id)},
        "notified_organization": ({"id": inc.notified_organization_id, "name": names.get(inc.notified_organization_id)}
                                  if inc.notified_organization_id else None),
        "created_at": inc.created_at, "updated_at": inc.updated_at, "reported_at": inc.reported_at,
        "notified_at": inc.notified_at, "acknowledged_at": inc.acknowledged_at, "resolved_at": inc.resolved_at,
        "closed_at": inc.closed_at,
        "can_edit": side is Side.REPORTER and inc.status == S.DRAFT.value,
        "can_report": side is Side.REPORTER and inc.status == S.DRAFT.value and inc.notified_organization_id is not None,
        "allowed_transitions": manual_targets(inc.status, side) if side else [],
    }


def incident_stats(db: Session, inc: Incident, org_id: uuid.UUID) -> dict:
    evidence = db.scalar(select(func.count()).select_from(Evidence).where(
        Evidence.incident_id == inc.id, or_(Evidence.owner_organization_id == org_id, Evidence.visibility == "shared"))) or 0
    acks = db.scalar(select(func.count()).select_from(Acknowledgment).where(Acknowledgment.incident_id == inc.id)) or 0
    return {"evidence": evidence, "acknowledgments": acks}


def timeline(db: Session, ctx: AuthContext, incident_id: uuid.UUID) -> dict:
    inc, _ = get_visible(db, ctx.org_id, incident_id)
    events = incident_events(db, inc.id)
    visible = [e for e in events if e.payload.get("visibility") == "both" or e.organization_id == ctx.org_id]
    users = {u.id: u.full_name for u in db.scalars(select(User).where(
        User.id.in_({e.actor_user_id for e in visible if e.actor_user_id}))).all()} if visible else {}
    names = org_names(db, {e.organization_id for e in visible})
    chain = verify_incident_chain(db, inc.id)
    return {
        "events": [{"id": e.id, "seq": e.seq, "event_type": e.event_type, "actor_user_id": e.actor_user_id,
                    "actor_name": users.get(e.actor_user_id) if e.actor_user_id else "System",
                    "organization_id": e.organization_id, "organization_name": names.get(e.organization_id),
                    "object_type": e.object_type, "object_id": e.object_id,
                    "payload": {k: v for k, v in e.payload.items() if k != "visibility"},
                    "created_at": e.created_at, "prev_hash": e.prev_hash, "event_hash": e.event_hash}
                   for e in visible],
        "total_events": len(events), "hidden_events": len(events) - len(visible), "chain": chain.as_dict(),
    }


def verify_chain(db: Session, ctx: AuthContext, client: Any, incident_id: uuid.UUID, deep: bool) -> dict:
    inc, _ = get_visible(db, ctx.org_id, incident_id)
    anchors, source = (fetch_anchors(db, client, inc.id) if deep else ([], "not_requested"))
    result = verify_incident_chain(db, inc.id, anchors)
    if source == "invalid":
        result = ChainVerification(False, result.checked, result.head_seq, result.head_hash,
                                   "registry_anchor_checksum_mismatch", None)
    return {**result.as_dict(), "anchors_source": source, "anchors_used": len(anchors)}
