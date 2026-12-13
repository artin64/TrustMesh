"""Document verification: hash the uploaded copy, compare with the local record AND with what the
registry itself returns (a real read). Result codes follow core/verification_logic.py."""
from __future__ import annotations

import uuid
from typing import Any, Callable, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import NotFound, PayloadTooLarge, Unprocessable
from app.core.hashing import EmptyFile, FileTooLarge, hash_and_copy
from app.core.verification_logic import Decision, Outcome, RegistryObservation, RegistryState, decide
from app.models import EvidenceVersion, RegistryRecord
from app.modules.audit.service import record_audit, record_incident_event, verify_incident_chain
from app.modules.auth.service import AuthContext
from app.modules.evidence.service import visible_evidence
from app.modules.registry.service import observe_registry


def verify_document(db: Session, settings: Settings, ctx: AuthContext, client: Any, *,
                    evidence_id: uuid.UUID, version_id: Optional[uuid.UUID], read: Callable[[int], bytes]) -> dict:
    try:
        hashed = hash_and_copy(read, None, settings.max_upload_bytes)
    except FileTooLarge:
        raise PayloadTooLarge("The file is too large.", code="file_too_large")
    except EmptyFile:
        raise Unprocessable("The file is empty.", code="empty_file")

    ev = inc = version = None
    try:  # an evidence item the caller may not see is reported exactly like one that does not exist
        ev, inc = visible_evidence(db, ctx.org_id, evidence_id)
    except NotFound:
        pass
    if ev is not None:
        stmt = select(EvidenceVersion).where(EvidenceVersion.evidence_id == ev.id)
        stmt = stmt.where(EvidenceVersion.id == version_id) if version_id else stmt.order_by(
            EvidenceVersion.version_number.desc()).limit(1)
        version = db.scalar(stmt)

    now = utcnow()
    if ev is None or version is None:
        decision = decide(record_found=False, computed_sha256=hashed.sha256, recorded_sha256=None,
                          registry=RegistryObservation(RegistryState.NOT_REGISTERED))
        record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="evidence.verification_performed",
                     object_type="evidence", object_id=None, ip=ctx.ip,
                     payload={"outcome": decision.outcome.value, "computed_sha256": hashed.sha256})
        db.commit()
        return {"outcome": decision.outcome.value, "local_check": decision.local_check,
                "registry_check": decision.registry_check, "findings": [], "computed_sha256": hashed.sha256,
                "recorded_sha256": None, "evidence": None, "registry": None, "history_integrity": "not_checked",
                "chain": None, "registry_payload_check": "not_checked", "blockchain_check": "not_checked",
                "registry_payload_sha256": None, "registry_checksum": None, "blockchain_checksum": None,
                "tar_version": None, "verified_at": now}

    record = db.scalar(select(RegistryRecord).where(RegistryRecord.subject_type == "evidence_version",
                                                    RegistryRecord.subject_id == version.id))
    observation = observe_registry(db, record, client)
    decision = decide(record_found=True, computed_sha256=hashed.sha256, recorded_sha256=version.sha256, registry=observation)
    chain = verify_incident_chain(db, inc.id)
    if not chain.ok:
        decision = Decision(Outcome.INTEGRITY_COMPROMISED, decision.local_check, decision.registry_check,
                            (*decision.findings, "audit_history_chain_broken"))
    event = record_incident_event(
        db, inc.id, event_type="evidence.verification_performed", actor_user_id=ctx.user.id, organization_id=ctx.org_id,
        object_type="evidence_version", object_id=version.id, visibility="both" if ev.visibility == "shared" else "owner",
        payload={"evidence_id": ev.id, "version_number": version.version_number, "outcome": decision.outcome.value,
                 "computed_sha256": hashed.sha256, "local_check": decision.local_check,
                 "registry_check": decision.registry_check, "findings": list(decision.findings)})
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="evidence.verification_performed",
                 object_type="evidence_version", object_id=version.id, ip=ctx.ip,
                 payload={"outcome": decision.outcome.value, "incident_id": inc.id})
    db.commit()
    return {
        "outcome": decision.outcome.value, "local_check": decision.local_check, "registry_check": decision.registry_check,
        "findings": list(decision.findings), "computed_sha256": hashed.sha256, "recorded_sha256": version.sha256,
        "registry_payload_check": observation.payload_check, "blockchain_check": observation.blockchain_check,
        "registry_payload_sha256": observation.payload_sha256, "registry_checksum": observation.registry_checksum,
        "blockchain_checksum": observation.blockchain_checksum, "tar_version": observation.tar_version,
        "evidence": {"id": ev.id, "title": ev.title, "incident_id": inc.id, "incident_reference": inc.reference,
                     "version_id": version.id, "version_number": version.version_number},
        "registry": None if record is None else {"status": record.status, "external_id": record.external_id,
                                                 "registry_endpoint": record.registry_endpoint,
                                                 "readback_verified_at": record.readback_verified_at},
        "history_integrity": "ok" if chain.ok else "broken", "chain": chain.as_dict(),
        "verified_at": now, "event_id": event.id,
    }
