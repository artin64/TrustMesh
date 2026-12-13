"""Dashboard numbers are computed from real rows only. Nothing is estimated or pre-filled."""
from __future__ import annotations

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import Evidence, EvidenceEvent, EvidenceHandover, Incident, RegistryRecord
from app.modules.acknowledgments.service import list_pending
from app.modules.auth.service import AuthContext
from app.modules.incidents.service import org_names
from app.modules.registry.service import integration_status


def build(db: Session, ctx: AuthContext, settings: Settings) -> dict:
    me = ctx.org_id
    visible = or_(Incident.reporting_organization_id == me,
                  and_(Incident.notified_organization_id == me, Incident.status != "draft"))
    by_status = {s: n for s, n in db.execute(select(Incident.status, func.count()).where(visible).group_by(Incident.status)).all()}
    reg = {s: n for s, n in db.execute(select(RegistryRecord.status, func.count()).where(
        RegistryRecord.organization_id == me, RegistryRecord.subject_type == "evidence_version")
        .group_by(RegistryRecord.status)).all()}
    handover_rows = db.execute(select(
        EvidenceHandover.sender_organization_id, EvidenceHandover.receiver_organization_id,
        EvidenceHandover.status, func.count(),
    ).where(or_(EvidenceHandover.sender_organization_id == me,
                EvidenceHandover.receiver_organization_id == me))
        .group_by(EvidenceHandover.sender_organization_id, EvidenceHandover.receiver_organization_id,
                  EvidenceHandover.status)).all()
    handover_statuses = ("draft", "pending_registry", "pending_acknowledgment", "receipt_pending_registry",
                         "accepted", "rejected", "verification_incomplete", "revoked")
    handovers = {"total": 0, "outgoing": 0, "incoming": 0, "signed_commitments": 0, "awaiting_receiver": 0,
                 "by_status": {state: 0 for state in handover_statuses}}
    for sender_id, receiver_id, state, count in handover_rows:
        handovers["total"] += count
        handovers["by_status"][state] += count
        if sender_id == me:
            handovers["outgoing"] += count
            if state != "draft":
                handovers["signed_commitments"] += count
        if receiver_id == me:
            handovers["incoming"] += count
            if state == "pending_acknowledgment":
                handovers["awaiting_receiver"] += count
    confirmed = {oid for oid, payload in db.execute(select(EvidenceEvent.object_id, EvidenceEvent.payload).where(
        EvidenceEvent.organization_id == me, EvidenceEvent.event_type == "evidence.verification_performed")
        .order_by(EvidenceEvent.created_at.desc()).limit(5000)).all() if payload.get("outcome") == "INTEGRITY_CONFIRMED"}
    pending = list_pending(db, ctx)
    events = db.execute(select(EvidenceEvent, Incident.reference).join(Incident, Incident.id == EvidenceEvent.incident_id)
                        .where(visible).order_by(EvidenceEvent.created_at.desc()).limit(80)).all()
    shown = [(e, ref) for e, ref in events if e.payload.get("visibility") == "both" or e.organization_id == me][:10]
    names = org_names(db, {e.organization_id for e, _ in shown})
    handover_events = db.execute(select(EvidenceEvent, Incident.reference).join(
        Incident, Incident.id == EvidenceEvent.incident_id).where(
            visible, EvidenceEvent.event_type.like("handover.%"))
        .order_by(EvidenceEvent.created_at.desc()).limit(80)).all()
    shown_handover_events = [(e, ref) for e, ref in handover_events
                             if e.payload.get("visibility") == "both" or e.organization_id == me][:10]
    handover_names = org_names(db, {e.organization_id for e, _ in shown_handover_events})
    status = integration_status(db, settings, me)
    return {
        "incidents": {"total": sum(by_status.values()), "by_status": by_status},
        "evidence": {
            "owned": db.scalar(select(func.count()).select_from(Evidence).where(Evidence.owner_organization_id == me)) or 0,
            "registered": reg.get("registered", 0),
            "registration_in_progress": sum(reg.get(s, 0) for s in ("pending", "submitting", "retry_scheduled", "submitted")),
            "registration_failed": reg.get("failed", 0),
            "verified": len(confirmed),
        },
        "pending_acknowledgments": {"incidents": len(pending["incidents"]), "evidence": len(pending["evidence"]),
                                    "total": len(pending["incidents"]) + len(pending["evidence"])},
        "handovers": handovers,
        "recent_exchange_activity": [{"id": e.id, "event_type": e.event_type, "incident_id": e.incident_id,
                                      "incident_reference": ref,
                                      "organization_name": handover_names.get(e.organization_id, "System"),
                                      "created_at": e.created_at}
                                     for e, ref in shown_handover_events],
        "recent_activity": [{"id": e.id, "event_type": e.event_type, "incident_id": e.incident_id, "incident_reference": ref,
                             "organization_name": names.get(e.organization_id, "System"), "created_at": e.created_at}
                            for e, ref in shown],
        "registry": {"mode": status["mode"], "round_trip_verified": status["round_trip_verified"],
                     "blockchain_configured": status["blockchain_configured"],
                     "last_readback_verified_at": status["last_readback_verified_at"],
                     "endpoint_host": status["endpoint_host"], "counts": status["counts"], "last_error": status["last_error"]},
    }
