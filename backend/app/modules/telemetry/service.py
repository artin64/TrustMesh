"""Tenant-scoped sensor credentials and append-only Suricata EVE ingestion."""
from __future__ import annotations

import hashlib
import hmac
import io
import re
import secrets
import uuid
from datetime import timedelta
from typing import Optional

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import Conflict, Forbidden, NotFound, Unauthorized, Unprocessable
from app.core.storage import Storage
from app.models import (Evidence, EvidenceVersion, Incident, TelemetryEvent, TelemetryEventEvidenceLink,
                        TelemetryEventIncidentLink, TelemetrySensor)
from app.modules.audit.service import record_audit, record_incident_event
from app.modules.auth.service import AuthContext
from app.modules.evidence import service as evidence_service
from app.modules.telemetry.eve import NormalizedEveRecord, normalize_eve_record
from app.schemas import TelemetrySensorCreateIn

_SENSOR_TOKEN = re.compile(r"^Bearer tm_sens_([0-9a-f]{32})\.([A-Za-z0-9_-]{43})$")
CONNECTED_SECONDS = 180


def _credential() -> tuple[str, str]:
    secret = secrets.token_urlsafe(32)
    return secret, hashlib.sha256(secret.encode("ascii")).hexdigest()


def authenticate_sensor(db: Session, authorization: Optional[str]) -> TelemetrySensor:
    match = _SENSOR_TOKEN.fullmatch(authorization or "")
    if match is None:
        raise Unauthorized("Sensor authentication failed.", code="sensor_auth_failed")
    try:
        sensor_id = uuid.UUID(hex=match.group(1))
    except ValueError:
        raise Unauthorized("Sensor authentication failed.", code="sensor_auth_failed") from None
    sensor = db.get(TelemetrySensor, sensor_id)
    supplied_hash = hashlib.sha256(match.group(2).encode("ascii")).hexdigest()
    if sensor is None or sensor.status != "active" or not hmac.compare_digest(sensor.credential_hash, supplied_hash):
        raise Unauthorized("Sensor authentication failed.", code="sensor_auth_failed")
    return sensor


def sensor_state(sensor: TelemetrySensor, *, now=None) -> str:
    now = now or utcnow()
    if sensor.status != "active" or sensor.last_seen_at is None:
        return "DISCONNECTED"
    if now - sensor.last_seen_at > timedelta(seconds=CONNECTED_SECONDS):
        return "DISCONNECTED"
    return sensor.ingestion_mode


def sensor_out(sensor: TelemetrySensor) -> dict:
    return {
        "id": sensor.id,
        "display_name": sensor.display_name,
        "source_type": sensor.source_type,
        "ingestion_mode": sensor.ingestion_mode,
        "state": sensor_state(sensor),
        "status": sensor.status,
        "credential_version": sensor.credential_version,
        "event_count": sensor.event_count,
        "created_at": sensor.created_at,
        "last_seen_at": sensor.last_seen_at,
        "revoked_at": sensor.revoked_at,
    }


def create_sensor(db: Session, ctx: AuthContext, data: TelemetrySensorCreateIn) -> dict:
    sensor_id = uuid.uuid4()
    secret, digest = _credential()
    sensor = TelemetrySensor(
        id=sensor_id, organization_id=ctx.org_id, display_name=data.display_name,
        source_type="suricata_eve", ingestion_mode=data.ingestion_mode,
        credential_hash=digest, credential_version=1, status="active",
        created_by_user_id=ctx.user.id,
    )
    db.add(sensor)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise Conflict("A sensor with this name already exists in the organization.",
                       code="sensor_name_conflict") from None
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="telemetry.sensor_registered",
                 object_type="telemetry_sensor", object_id=sensor.id,
                 payload={"source_type": sensor.source_type, "ingestion_mode": sensor.ingestion_mode,
                          "credential_version": sensor.credential_version}, ip=ctx.ip)
    db.commit()
    return {**sensor_out(sensor), "credential": f"tm_sens_{sensor.id.hex}.{secret}",
            "credential_display": "shown_once"}


def list_sensors(db: Session, org_id: uuid.UUID) -> list[dict]:
    rows = db.scalars(select(TelemetrySensor).where(TelemetrySensor.organization_id == org_id)
                      .order_by(TelemetrySensor.created_at.desc())).all()
    return [sensor_out(row) for row in rows]


def _sensor_for_org(db: Session, org_id: uuid.UUID, sensor_id: uuid.UUID, *, lock: bool = False) -> TelemetrySensor:
    stmt = select(TelemetrySensor).where(TelemetrySensor.id == sensor_id,
                                         TelemetrySensor.organization_id == org_id)
    if lock:
        stmt = stmt.with_for_update()
    sensor = db.scalar(stmt)
    if sensor is None:
        raise NotFound("Sensor not found.")
    return sensor


def rotate_sensor_credential(db: Session, ctx: AuthContext, sensor_id: uuid.UUID) -> dict:
    sensor = _sensor_for_org(db, ctx.org_id, sensor_id, lock=True)
    if sensor.status != "active":
        raise Conflict("Revoked sensor credentials cannot be rotated.", code="sensor_revoked")
    secret, digest = _credential()
    sensor.credential_hash = digest
    sensor.credential_version += 1
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="telemetry.sensor_credential_rotated",
                 object_type="telemetry_sensor", object_id=sensor.id,
                 payload={"credential_version": sensor.credential_version}, ip=ctx.ip)
    db.commit()
    return {**sensor_out(sensor), "credential": f"tm_sens_{sensor.id.hex}.{secret}",
            "credential_display": "shown_once"}


def revoke_sensor(db: Session, ctx: AuthContext, sensor_id: uuid.UUID) -> dict:
    sensor = _sensor_for_org(db, ctx.org_id, sensor_id, lock=True)
    if sensor.status == "revoked":
        return sensor_out(sensor)
    sensor.status = "revoked"
    sensor.revoked_at = utcnow()
    sensor.revoked_by_user_id = ctx.user.id
    # Retain no usable credential verifier after revocation.
    sensor.credential_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    sensor.credential_version += 1
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="telemetry.sensor_revoked",
                 object_type="telemetry_sensor", object_id=sensor.id,
                 payload={"credential_version": sensor.credential_version}, ip=ctx.ip)
    db.commit()
    return sensor_out(sensor)


def _insert_event(db: Session, sensor: TelemetrySensor, normalized: NormalizedEveRecord) -> tuple[TelemetryEvent, bool]:
    existing = db.scalar(select(TelemetryEvent).where(
        TelemetryEvent.sensor_id == sensor.id, TelemetryEvent.source_digest == normalized.source_digest))
    if existing is not None:
        return existing, False
    row = TelemetryEvent(
        sensor_id=sensor.id, event_type=normalized.event_type, observed_at=normalized.observed_at,
        source_digest=normalized.source_digest, raw_record=normalized.raw_record,
        src_ip=normalized.src_ip, src_port=normalized.src_port, dest_ip=normalized.dest_ip,
        dest_port=normalized.dest_port, protocol=normalized.protocol, flow_id=normalized.flow_id,
        signature=normalized.signature, signature_id=normalized.signature_id,
        category=normalized.category, engine_severity=normalized.engine_severity,
        source_ref=normalized.source_ref,
    )
    savepoint = db.begin_nested()
    try:
        db.add(row)
        db.flush()
        savepoint.commit()
        return row, True
    except IntegrityError:
        savepoint.rollback()
        existing = db.scalar(select(TelemetryEvent).where(
            TelemetryEvent.sensor_id == sensor.id, TelemetryEvent.source_digest == normalized.source_digest))
        if existing is not None:
            return existing, False
        raise


def ingest_records(db: Session, sensor: TelemetrySensor, raw_records: list[bytes]) -> dict:
    # Parse and validate all records before writing any row; malformed batches are atomic failures.
    normalized = [normalize_eve_record(raw) for raw in raw_records]
    now = utcnow()
    items = []
    accepted = duplicates = 0
    for record in normalized:
        row, inserted = _insert_event(db, sensor, record)
        accepted += int(inserted)
        duplicates += int(not inserted)
        items.append({"id": row.id, "source_digest": row.source_digest,
                      "status": "ingested" if inserted else "duplicate"})
    sensor.last_seen_at = now
    sensor.event_count += accepted
    if accepted:
        sensor.last_event_at = now
        record_audit(db, org_id=sensor.organization_id, actor_user_id=None,
                     event_type="telemetry.events_ingested", object_type="telemetry_sensor",
                     object_id=sensor.id,
                     payload={"accepted": accepted, "duplicates": duplicates,
                              "credential_version": sensor.credential_version,
                              "ingestion_mode": sensor.ingestion_mode})
    db.commit()
    return {"accepted": accepted, "duplicates": duplicates, "items": items,
            "sensor_id": sensor.id, "ingestion_mode": sensor.ingestion_mode,
            "received_at": now}


def heartbeat(db: Session, sensor: TelemetrySensor) -> dict:
    sensor.last_seen_at = utcnow()
    db.commit()
    return {"sensor_id": sensor.id, "state": sensor_state(sensor), "received_at": sensor.last_seen_at}


def _event_scope(org_id: uuid.UUID):
    return select(TelemetryEvent, TelemetrySensor).join(
        TelemetrySensor, TelemetrySensor.id == TelemetryEvent.sensor_id
    ).where(TelemetrySensor.organization_id == org_id)


def _link_details(db: Session, org_id: uuid.UUID, event_ids: list[uuid.UUID]) -> tuple[dict, dict]:
    incident_map: dict[uuid.UUID, list[dict]] = {eid: [] for eid in event_ids}
    evidence_map: dict[uuid.UUID, list[dict]] = {eid: [] for eid in event_ids}
    if not event_ids:
        return incident_map, evidence_map
    incident_rows = db.execute(
        select(TelemetryEventIncidentLink.event_id, Incident.id, Incident.reference, Incident.title)
        .join(Incident, Incident.id == TelemetryEventIncidentLink.incident_id)
        .where(TelemetryEventIncidentLink.organization_id == org_id,
               TelemetryEventIncidentLink.event_id.in_(event_ids))
    ).all()
    for event_id, incident_id, reference, title in incident_rows:
        incident_map[event_id].append({"id": incident_id, "reference": reference, "title": title})
    evidence_rows = db.execute(
        select(TelemetryEventEvidenceLink.event_id, EvidenceVersion.id, EvidenceVersion.sha256,
               EvidenceVersion.size_bytes)
        .join(EvidenceVersion, EvidenceVersion.id == TelemetryEventEvidenceLink.evidence_version_id)
        .where(TelemetryEventEvidenceLink.organization_id == org_id,
               TelemetryEventEvidenceLink.event_id.in_(event_ids))
    ).all()
    for event_id, version_id, digest, size in evidence_rows:
        evidence_map[event_id].append({"version_id": version_id, "sha256": digest, "size_bytes": size})
    return incident_map, evidence_map


def _event_out(event: TelemetryEvent, sensor: TelemetrySensor, incidents: dict, evidence: dict) -> dict:
    return {
        "id": event.id, "sensor_id": sensor.id, "sensor_name": sensor.display_name,
        "source_type": sensor.source_type, "ingestion_mode": sensor.ingestion_mode,
        "event_type": event.event_type, "observed_at": event.observed_at,
        "ingested_at": event.ingested_at, "source_digest": event.source_digest,
        "src_ip": event.src_ip, "src_port": event.src_port, "dest_ip": event.dest_ip,
        "dest_port": event.dest_port, "protocol": event.protocol, "flow_id": event.flow_id,
        "signature": event.signature, "signature_id": event.signature_id,
        "category": event.category, "engine_severity": event.engine_severity,
        "source_ref": event.source_ref, "incidents": incidents.get(event.id, []),
        "preserved_evidence": evidence.get(event.id, []),
    }


def list_events(db: Session, org_id: uuid.UUID, *, event_type: Optional[str], sensor_id: Optional[uuid.UUID],
                query: Optional[str], page: int, page_size: int) -> dict:
    stmt = _event_scope(org_id)
    count_stmt = select(func.count()).select_from(TelemetryEvent).join(
        TelemetrySensor, TelemetrySensor.id == TelemetryEvent.sensor_id
    ).where(TelemetrySensor.organization_id == org_id)
    if event_type:
        stmt = stmt.where(TelemetryEvent.event_type == event_type)
        count_stmt = count_stmt.where(TelemetryEvent.event_type == event_type)
    if sensor_id:
        stmt = stmt.where(TelemetryEvent.sensor_id == sensor_id)
        count_stmt = count_stmt.where(TelemetryEvent.sensor_id == sensor_id)
    if query:
        escaped = query.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        clause = or_(TelemetryEvent.src_ip.ilike(pattern, escape="\\"),
                     TelemetryEvent.dest_ip.ilike(pattern, escape="\\"),
                     TelemetryEvent.signature.ilike(pattern, escape="\\"),
                     TelemetryEvent.category.ilike(pattern, escape="\\"),
                     TelemetryEvent.flow_id.ilike(pattern, escape="\\"),
                     TelemetrySensor.display_name.ilike(pattern, escape="\\"))
        stmt = stmt.where(clause)
        count_stmt = count_stmt.where(clause)
    total = db.scalar(count_stmt) or 0
    rows = db.execute(stmt.order_by(TelemetryEvent.ingested_at.desc(), TelemetryEvent.id.desc())
                      .offset((page - 1) * page_size).limit(page_size)).all()
    ids = [event.id for event, _sensor in rows]
    incident_map, evidence_map = _link_details(db, org_id, ids)
    return {"items": [_event_out(event, sensor, incident_map, evidence_map) for event, sensor in rows],
            "total": total, "page": page, "page_size": page_size}


def get_event(db: Session, org_id: uuid.UUID, event_id: uuid.UUID) -> tuple[TelemetryEvent, TelemetrySensor, dict]:
    row = db.execute(_event_scope(org_id).where(TelemetryEvent.id == event_id)).first()
    if row is None:
        raise NotFound("Telemetry event not found.")
    event, sensor = row
    incident_map, evidence_map = _link_details(db, org_id, [event.id])
    return event, sensor, _event_out(event, sensor, incident_map, evidence_map)


def link_event_to_incident(db: Session, ctx: AuthContext, event_id: uuid.UUID,
                           incident_id: uuid.UUID) -> dict:
    event, sensor, _ = get_event(db, ctx.org_id, event_id)
    incident = db.scalar(select(Incident).where(
        Incident.id == incident_id, Incident.reporting_organization_id == ctx.org_id))
    if incident is None:
        # Do not reveal whether a foreign organization's incident exists.
        raise NotFound("Incident not found.")
    existing = db.scalar(select(TelemetryEventIncidentLink).where(
        TelemetryEventIncidentLink.organization_id == ctx.org_id,
        TelemetryEventIncidentLink.event_id == event.id,
        TelemetryEventIncidentLink.incident_id == incident.id))
    if existing is None:
        link = TelemetryEventIncidentLink(event_id=event.id, organization_id=ctx.org_id,
                                          incident_id=incident.id, linked_by_user_id=ctx.user.id)
        savepoint = db.begin_nested()
        try:
            db.add(link)
            db.flush()
            record_incident_event(
                db, incident.id, event_type="telemetry.event_linked", actor_user_id=ctx.user.id,
                organization_id=ctx.org_id, object_type="telemetry_event", object_id=event.id,
                payload={"event_id": event.id, "source_digest": event.source_digest,
                         "sensor_id": sensor.id, "event_type": event.event_type}, visibility="owner")
            record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                         event_type="telemetry.event_linked", object_type="telemetry_event",
                         object_id=event.id, payload={"incident_id": incident.id}, ip=ctx.ip)
            savepoint.commit()
        except IntegrityError:
            savepoint.rollback()
            existing = db.scalar(select(TelemetryEventIncidentLink).where(
                TelemetryEventIncidentLink.organization_id == ctx.org_id,
                TelemetryEventIncidentLink.event_id == event.id,
                TelemetryEventIncidentLink.incident_id == incident.id))
            if existing is None:
                raise
        db.commit()
    return get_event(db, ctx.org_id, event_id)[2]


def preserve_event(db: Session, settings: Settings, storage: Storage, ctx: AuthContext,
                   event_id: uuid.UUID, incident_id: uuid.UUID) -> dict:
    event, sensor, event_view = get_event(db, ctx.org_id, event_id)
    incident = db.scalar(select(Incident).where(
        Incident.id == incident_id, Incident.reporting_organization_id == ctx.org_id))
    if incident is None:
        raise NotFound("Incident not found.")
    incident_link = db.scalar(select(TelemetryEventIncidentLink.id).where(
        TelemetryEventIncidentLink.organization_id == ctx.org_id,
        TelemetryEventIncidentLink.event_id == event.id,
        TelemetryEventIncidentLink.incident_id == incident.id))
    if incident_link is None:
        raise Conflict("Link the observation to this incident before preserving it.", code="event_not_linked")
    old_link = db.scalar(select(TelemetryEventEvidenceLink).where(
        TelemetryEventEvidenceLink.organization_id == ctx.org_id,
        TelemetryEventEvidenceLink.event_id == event.id))
    if old_link is not None:
        version = db.get(EvidenceVersion, old_link.evidence_version_id)
        if version is None or version.sha256 != event.source_digest:
            raise Conflict("The preserved evidence no longer matches its source digest.",
                           code="preserved_digest_mismatch")
        return {"event_id": event.id, "source_digest": event.source_digest,
                "evidence": evidence_service.get_evidence(db, ctx, old_link.evidence_id),
                "evidence_digest_matches": True,
                "already_preserved": True}

    description = (f"Original Suricata EVE record; sensor {sensor.id}; source digest {event.source_digest}. "
                   "The source timestamp is an untrusted sensor claim; received_at is recorded separately.")
    evidence_id = uuid.uuid5(uuid.NAMESPACE_URL,
                             f"trustmesh:suricata-eve:{ctx.org_id}:{event.id}:{incident.id}")
    title = f"Suricata EVE record {event.id}"
    existing_evidence = db.get(Evidence, evidence_id)
    if existing_evidence is not None and (
        existing_evidence.owner_organization_id != ctx.org_id or
        existing_evidence.incident_id != incident.id or existing_evidence.title != title
    ):
        raise Conflict("The deterministic evidence reference is already used.", code="evidence_reference_conflict")
    latest = db.scalar(select(EvidenceVersion).where(EvidenceVersion.evidence_id == evidence_id)
                       .order_by(EvidenceVersion.version_number.desc()).limit(1))
    if latest is not None:
        if latest.sha256 != event.source_digest:
            raise Conflict("The preserved evidence no longer matches its source digest.",
                           code="preserved_digest_mismatch")
        evidence = evidence_service.get_evidence(db, ctx, evidence_id)
    else:
        if existing_evidence is None:
            existing_evidence = Evidence(
                id=evidence_id, incident_id=incident.id, owner_organization_id=ctx.org_id,
                title=title, description=description, visibility="private", created_by_user_id=ctx.user.id,
            )
            db.add(existing_evidence)
            db.flush()
        evidence = evidence_service.upload_evidence(
            db, settings, storage, ctx, incident.id, read=io.BytesIO(event.raw_record).read,
            filename=f"suricata-eve-{event.id}.json", title=title,
            description=description, evidence_id=evidence_id,
        )
    version = evidence["latest_version"]
    if version["sha256"] != event.source_digest:
        raise Conflict("The preserved evidence digest does not match the source record.",
                       code="preserved_digest_mismatch")
    db.add(TelemetryEventEvidenceLink(
        event_id=event.id, organization_id=ctx.org_id, evidence_id=evidence["id"],
        evidence_version_id=version["id"], linked_by_user_id=ctx.user.id,
    ))
    record_incident_event(
        db, incident.id, event_type="telemetry.event_preserved", actor_user_id=ctx.user.id,
        organization_id=ctx.org_id, object_type="evidence_version", object_id=version["id"],
        payload={"event_id": event.id, "source_digest": event.source_digest,
                 "evidence_id": evidence["id"], "evidence_version_id": version["id"]}, visibility="owner")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                 event_type="telemetry.event_preserved", object_type="telemetry_event",
                 object_id=event.id, payload={"incident_id": incident.id,
                                              "evidence_version_id": version["id"],
                                              "source_digest": event.source_digest}, ip=ctx.ip)
    db.commit()
    return {"event_id": event.id, "source_digest": event.source_digest,
            "evidence": evidence, "evidence_digest_matches": True, "already_preserved": False}

