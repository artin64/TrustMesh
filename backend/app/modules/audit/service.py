"""Audit logging: append-only, hash-chained event writers.

Two chains share one implementation:
* incident timeline  -> table evidence_events, chain_key ``incident:<id>``
* security audit log -> table audit_logs,      chain_key ``org:<id>`` / ``system``
"""
from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Iterable, Optional

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.chain import GENESIS_HASH, ChainVerification, compute_event_hash, format_timestamp, verify_chain
from app.core.clock import utcnow
from app.models import AuditLog, EvidenceEvent


def jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return format_timestamp(value)
    if isinstance(value, Enum):
        return value.value
    return value


def incident_chain_key(incident_id: Any) -> str:
    return f"incident:{incident_id}"


def org_chain_key(org_id: Any) -> str:
    return f"org:{org_id}" if org_id else "system"


def _lock(db: Session, chain_key: str) -> None:
    """Serialise appends to one chain (PostgreSQL). The UNIQUE(chain_key, seq)
    constraint is the second line of defence on every backend."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": chain_key})


def _append(db: Session, model: Any, chain_key: str, *, event_type: str, actor_user_id: Optional[uuid.UUID],
            organization_id: Optional[uuid.UUID], object_type: str, object_id: Any, payload: dict, **extra: Any):
    _lock(db, chain_key)
    last = db.execute(select(model.seq, model.event_hash).where(model.chain_key == chain_key)
                      .order_by(model.seq.desc()).limit(1)).first()
    seq = last.seq + 1 if last else 1
    prev_hash = last.event_hash if last else GENESIS_HASH
    event_id, created_at = uuid.uuid4(), utcnow()
    object_id = None if object_id is None else str(object_id)
    payload = jsonable(payload)
    event_hash = compute_event_hash(
        id=event_id, chain_key=chain_key, seq=seq, event_type=event_type, actor_user_id=actor_user_id,
        organization_id=organization_id, object_type=object_type, object_id=object_id, payload=payload,
        created_at=created_at, prev_hash=prev_hash)
    row = model(id=event_id, chain_key=chain_key, seq=seq, event_type=event_type, actor_user_id=actor_user_id,
                organization_id=organization_id, object_type=object_type, object_id=object_id, payload=payload,
                created_at=created_at, prev_hash=prev_hash, event_hash=event_hash, **extra)
    db.add(row)
    db.flush()
    return row


def record_audit(db: Session, *, org_id: Optional[uuid.UUID], actor_user_id: Optional[uuid.UUID], event_type: str,
                 object_type: str, object_id: Any = None, payload: Optional[dict] = None,
                 ip: Optional[str] = None) -> AuditLog:
    body = dict(payload or {})
    if ip:
        body["ip"] = ip
    return _append(db, AuditLog, org_chain_key(org_id), event_type=event_type, actor_user_id=actor_user_id,
                   organization_id=org_id, object_type=object_type, object_id=object_id, payload=body)


def record_incident_event(db: Session, incident_id: uuid.UUID, *, event_type: str,
                          actor_user_id: Optional[uuid.UUID], organization_id: Optional[uuid.UUID],
                          object_type: str, object_id: Any, payload: Optional[dict] = None,
                          visibility: str = "both") -> EvidenceEvent:
    """visibility: 'both' = both participating organizations see it; 'owner' = only organization_id."""
    body = {**(payload or {}), "visibility": visibility}
    return _append(db, EvidenceEvent, incident_chain_key(incident_id), event_type=event_type,
                   actor_user_id=actor_user_id, organization_id=organization_id, object_type=object_type,
                   object_id=object_id, payload=body, incident_id=incident_id)


def verify_audit_chain(db: Session, org_id: Optional[uuid.UUID]):
    rows = db.scalars(select(AuditLog).where(AuditLog.chain_key == org_chain_key(org_id))
                      .order_by(AuditLog.seq)).all()
    return verify_chain(rows)


def incident_events(db: Session, incident_id: uuid.UUID) -> list[EvidenceEvent]:
    return list(db.scalars(select(EvidenceEvent).where(EvidenceEvent.chain_key == incident_chain_key(incident_id))
                           .order_by(EvidenceEvent.seq)).all())


def verify_incident_chain(db: Session, incident_id: uuid.UUID, anchors: Iterable[tuple[int, str]] = ()):
    return verify_chain(incident_events(db, incident_id), anchors=anchors)
