"""Evidence: secure ingestion, immutable versions, sharing between organizations, safe download."""
from __future__ import annotations

import hashlib
import logging
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Optional

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import Conflict, Forbidden, NotFound, PayloadTooLarge, Unprocessable, UnsupportedMedia
from app.core.filetype import UnsupportedFileType, detect_file_type
from app.core.hashing import EmptyFile, FileTooLarge, hash_and_copy
from app.core.incident_state import IncidentStatus as S, Side
from app.core.storage import Storage
from app.core.textutil import safe_filename
from app.models import Evidence, EvidenceVersion, Incident, RegistryRecord
from app.modules.audit.service import record_audit, record_incident_event
from app.modules.auth.service import AuthContext
from app.modules.incidents.access import counterparty_id, evidence_visible
from app.modules.incidents.service import get_visible, org_names
from app.modules.notifications.service import notify, org_recipients
from app.modules.registry.service import enqueue_evidence_record

log = logging.getLogger("trustmesh.evidence")


def _ingest(storage: Storage, settings: Settings, read: Callable[[int], bytes], filename: str):
    """Stream to a private temp file while hashing the ORIGINAL bytes, then sniff the real type."""
    tmp_path, fh = storage.open_temp()
    try:
        try:
            hashed = hash_and_copy(read, fh, settings.max_upload_bytes)
        finally:
            fh.close()
        detected = detect_file_type(hashed.head, tmp_path, filename, settings.upload_kinds)
        return storage.commit(tmp_path), hashed, detected
    except FileTooLarge:
        raise PayloadTooLarge(f"The file exceeds the {settings.max_upload_bytes // (1024 * 1024)} MB limit.", code="file_too_large")
    except EmptyFile:
        raise Unprocessable("The file is empty.", code="empty_file")
    except UnsupportedFileType as exc:
        raise UnsupportedMedia(exc.message, code=exc.code)
    finally:
        storage.discard_temp(tmp_path)  # no-op once committed


def visible_evidence(db: Session, org_id: uuid.UUID, evidence_id: uuid.UUID) -> tuple[Evidence, Incident]:
    ev = db.get(Evidence, evidence_id)
    inc = db.get(Incident, ev.incident_id) if ev is not None else None
    if ev is None or inc is None or not evidence_visible(ev, inc, org_id):
        raise NotFound("Evidence not found.")
    return ev, inc


def upload_evidence(db: Session, settings: Settings, storage: Storage, ctx: AuthContext, incident_id: uuid.UUID, *,
                    read: Callable[[int], bytes], filename: str, title: str, description: str,
                    evidence_id: Optional[uuid.UUID]) -> dict:
    inc, side = get_visible(db, ctx.org_id, incident_id, for_update=True)
    if inc.status == S.CLOSED.value:
        raise Conflict("Closed incidents cannot receive new evidence.", code="incident_closed")
    evidence: Optional[Evidence] = None
    if evidence_id is not None:
        evidence = db.scalar(select(Evidence).where(Evidence.id == evidence_id, Evidence.incident_id == inc.id))
        if evidence is None or not evidence_visible(evidence, inc, ctx.org_id):
            raise NotFound("Evidence not found.")
        if evidence.owner_organization_id != ctx.org_id:
            raise Forbidden("Only the owning organization can add a version.", code="not_evidence_owner")

    key, hashed, detected = _ingest(storage, settings, read, filename)
    try:
        if evidence is None:
            evidence = Evidence(incident_id=inc.id, owner_organization_id=ctx.org_id, title=title,
                                description=description, created_by_user_id=ctx.user.id,
                                visibility="shared" if side is Side.RECIPIENT else "private")
            db.add(evidence)
            db.flush()
            number = 1
        else:
            number = (db.scalar(select(func.max(EvidenceVersion.version_number)).where(
                EvidenceVersion.evidence_id == evidence.id)) or 0) + 1
        version = EvidenceVersion(evidence_id=evidence.id, version_number=number, original_filename=safe_filename(filename),
                                  storage_key=key, size_bytes=hashed.size, sha256=hashed.sha256,
                                  detected_kind=detected.kind, mime_type=detected.mime, uploaded_by_user_id=ctx.user.id)
        db.add(version)
        db.flush()
        shared = evidence.visibility == "shared"
        event = record_incident_event(
            db, inc.id, event_type="evidence.version_added", actor_user_id=ctx.user.id, organization_id=ctx.org_id,
            object_type="evidence_version", object_id=version.id, visibility="both" if shared else "owner",
            payload={"evidence_id": evidence.id, "version_number": number, "sha256": hashed.sha256,
                     "size_bytes": hashed.size, "detected_type": detected.kind})
        enqueue_evidence_record(db, org_id=ctx.org_id, incident=inc, evidence=evidence, version=version, event=event)
        record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="evidence.uploaded",
                     object_type="evidence_version", object_id=version.id, ip=ctx.ip,
                     payload={"incident_id": inc.id, "sha256": hashed.sha256, "size_bytes": hashed.size})
        other = counterparty_id(inc, ctx.org_id)
        if shared and other is not None:
            notify(db, settings, org_recipients(db, other), org_id=other, kind="evidence.version_added",
                   title=f"New evidence on incident {inc.reference}", body=f"{evidence.title} (version {number})",
                   object_type="evidence", object_id=evidence.id)
        db.commit()
    except Exception:
        db.rollback()
        storage.delete(key)  # never leave an orphaned file behind a failed transaction
        raise
    return get_evidence(db, ctx, evidence.id)


def share_evidence(db: Session, settings: Settings, ctx: AuthContext, evidence_id: uuid.UUID) -> dict:
    ev, _ = visible_evidence(db, ctx.org_id, evidence_id)
    if ev.owner_organization_id != ctx.org_id:
        raise Forbidden("Only the owning organization can share evidence.", code="not_evidence_owner")
    inc, _ = get_visible(db, ctx.org_id, ev.incident_id, for_update=True)
    if inc.notified_organization_id is None:
        raise Unprocessable("Select the organization to notify before sharing evidence.", code="notified_organization_required")
    if inc.status == S.CLOSED.value:
        raise Conflict("Closed incidents cannot be changed.", code="incident_closed")
    if ev.visibility == "shared":
        raise Conflict("This evidence is already shared.", code="already_shared")
    ev.visibility = "shared"
    versions = db.scalars(select(EvidenceVersion).where(EvidenceVersion.evidence_id == ev.id)
                          .order_by(EvidenceVersion.version_number)).all()
    record_incident_event(db, inc.id, event_type="evidence.shared", actor_user_id=ctx.user.id, organization_id=ctx.org_id,
                          object_type="evidence", object_id=ev.id, visibility="both",
                          payload={"evidence_id": ev.id, "versions": [{"version_number": v.version_number, "sha256": v.sha256}
                                                                      for v in versions]})
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="evidence.shared",
                 object_type="evidence", object_id=ev.id, ip=ctx.ip, payload={"incident_id": inc.id})
    if inc.status != S.DRAFT.value:
        notify(db, settings, org_recipients(db, inc.notified_organization_id), org_id=inc.notified_organization_id,
               kind="evidence.shared", title=f"Evidence shared on incident {inc.reference}", body=ev.title,
               object_type="evidence", object_id=ev.id)
    db.commit()
    return get_evidence(db, ctx, ev.id)


def _serialize(db: Session, rows: list[Evidence], org_id: uuid.UUID) -> list[dict]:
    if not rows:
        return []
    ids = [e.id for e in rows]
    versions = db.scalars(select(EvidenceVersion).where(EvidenceVersion.evidence_id.in_(ids))
                          .order_by(EvidenceVersion.version_number)).all()
    records = {r.subject_id: r for r in db.scalars(select(RegistryRecord).where(
        RegistryRecord.subject_type == "evidence_version",
        RegistryRecord.subject_id.in_([v.id for v in versions]))).all()} if versions else {}
    by_ev: dict = defaultdict(list)
    for v in versions:
        by_ev[v.evidence_id].append(v)
    incidents = {i.id: i for i in db.scalars(select(Incident).where(Incident.id.in_({e.incident_id for e in rows}))).all()}
    names = org_names(db, {e.owner_organization_id for e in rows})
    out = []
    for e in rows:
        owner = e.owner_organization_id == org_id
        vs = []
        for v in by_ev.get(e.id, []):
            r = records.get(v.id)
            registry = None if r is None else {
                "record_id": r.id, "status": r.status, "external_id": r.external_id, "registered_at": r.registered_at,
                "readback_verified_at": r.readback_verified_at, "registry_endpoint": r.registry_endpoint,
                # operational detail is only for the organization that owns the registration
                "last_error_code": r.last_error_code if owner else None, "attempts": r.attempts if owner else None}
            vs.append({"id": v.id, "version_number": v.version_number, "original_filename": v.original_filename,
                       "size_bytes": v.size_bytes, "sha256": v.sha256, "mime_type": v.mime_type,
                       "detected_kind": v.detected_kind, "created_at": v.created_at, "registry": registry})
        inc = incidents.get(e.incident_id)
        out.append({"id": e.id, "incident_id": e.incident_id, "incident_reference": inc.reference if inc else None,
                    "title": e.title, "description": e.description, "visibility": e.visibility, "is_owner": owner,
                    "owner_organization": {"id": e.owner_organization_id, "name": names.get(e.owner_organization_id)},
                    "created_at": e.created_at, "versions": vs, "latest_version": vs[-1] if vs else None})
    return out


def get_evidence(db: Session, ctx: AuthContext, evidence_id: uuid.UUID) -> dict:
    ev, _ = visible_evidence(db, ctx.org_id, evidence_id)
    return _serialize(db, [ev], ctx.org_id)[0]


def list_for_incident(db: Session, ctx: AuthContext, incident_id: uuid.UUID) -> list[dict]:
    inc, _ = get_visible(db, ctx.org_id, incident_id)
    rows = db.scalars(select(Evidence).where(
        Evidence.incident_id == inc.id,
        or_(Evidence.owner_organization_id == ctx.org_id, Evidence.visibility == "shared"))
        .order_by(Evidence.created_at)).all()
    return _serialize(db, list(rows), ctx.org_id)


def list_all(db: Session, ctx: AuthContext, *, incident_id: Optional[uuid.UUID], q: Optional[str], page: int, page_size: int):
    me = ctx.org_id
    visible = or_(Incident.reporting_organization_id == me,
                  and_(Incident.notified_organization_id == me, Incident.status != S.DRAFT.value))
    cond = [visible, or_(Evidence.owner_organization_id == me, Evidence.visibility == "shared")]
    if incident_id:
        cond.append(Evidence.incident_id == incident_id)
    if q:
        pattern = "%" + q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        cond.append(Evidence.title.ilike(pattern, escape="\\"))
    base = select(Evidence).join(Incident, Incident.id == Evidence.incident_id).where(*cond)
    total = db.scalar(select(func.count()).select_from(Evidence).join(Incident, Incident.id == Evidence.incident_id).where(*cond)) or 0
    rows = db.scalars(base.order_by(Evidence.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    return _serialize(db, list(rows), me), total


def open_version(db: Session, storage: Storage, ctx: AuthContext, evidence_id: uuid.UUID,
                 version_id: uuid.UUID) -> tuple[EvidenceVersion, Path]:
    """Authorise, re-check the stored bytes against the recorded SHA-256, then allow download."""
    ev, inc = visible_evidence(db, ctx.org_id, evidence_id)
    version = db.scalar(select(EvidenceVersion).where(EvidenceVersion.id == version_id, EvidenceVersion.evidence_id == ev.id))
    if version is None:
        raise NotFound("Evidence version not found.")
    path = storage.path_for(version.storage_key)
    if not path.is_file():
        record_audit(db, org_id=ev.owner_organization_id, actor_user_id=ctx.user.id,
                     event_type="evidence.storage_file_missing", object_type="evidence_version", object_id=version.id)
        db.commit()
        raise Conflict("The stored file is missing. The incident has been logged.", code="stored_file_missing")
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != version.sha256:
        log.error("stored evidence %s failed its integrity check", version.id)
        record_audit(db, org_id=ev.owner_organization_id, actor_user_id=ctx.user.id,
                     event_type="evidence.storage_integrity_failure", object_type="evidence_version", object_id=version.id)
        db.commit()
        raise Conflict("The stored file failed its integrity check and was not served. The incident has been logged.",
                       code="stored_file_corrupted")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="evidence.downloaded",
                 object_type="evidence_version", object_id=version.id, ip=ctx.ip, payload={"incident_id": inc.id})
    if ev.owner_organization_id != ctx.org_id:  # cross-organization access is part of the shared timeline
        record_incident_event(db, inc.id, event_type="evidence.accessed", actor_user_id=ctx.user.id,
                              organization_id=ctx.org_id, object_type="evidence_version", object_id=version.id,
                              payload={"evidence_id": ev.id, "version_number": version.version_number}, visibility="both")
    db.commit()
    return version, path
