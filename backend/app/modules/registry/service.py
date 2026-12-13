"""Registration outbox for the external registry (Compellio).

Guarantees
* Evidence is stored and its registry row is created in the SAME transaction: an unavailable
  registry can delay registration but never lose evidence.
* One row per subject (UNIQUE constraint) - no duplicate rows by construction.
* A row is claimed (status=submitting) and committed BEFORE the network call, so two workers
  cannot submit it concurrently; a crashed attempt is recovered as an *ambiguous* attempt.
* Only the worker submits. Status ``registered`` means "the registry returned a permanent id".
  It never means "verified" - that needs a read-back (see observe_registry).
"""
from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.canonical import canonical_json
from app.core.chain import format_timestamp
from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import Conflict, NotFound
from app.core.verification_logic import RegistryObservation, RegistryState
from app.integrations.compellio import CompellioClient, Delivery, RegistryError, RetryPolicy
from app.integrations.compellio import payloads
from app.integrations.compellio.client import normalize_checksum, parse_tar_id
from app.models import REGISTRY_STATUSES, EvidenceEvent, RegistryRecord
from app.modules.audit.service import incident_chain_key

log = logging.getLogger("trustmesh.registry")
UNAVAILABLE_CODES = {"connection_failed", "timeout", "server_error", "rate_limited", "auth_failed"}


def policy_from_settings(settings: Settings) -> RetryPolicy:
    return RetryPolicy(max_attempts=settings.registry_max_attempts, base_seconds=settings.registry_backoff_base_seconds,
                       max_seconds=settings.registry_backoff_max_seconds)


def _new_record(db: Session, *, org_id: uuid.UUID, incident_id: uuid.UUID, subject_type: str, subject_id: uuid.UUID,
                record_id: uuid.UUID, payload: dict) -> RegistryRecord:
    rec = RegistryRecord(id=record_id, organization_id=org_id, incident_id=incident_id, subject_type=subject_type,
                         subject_id=subject_id, payload=payload,
                         payload_sha256=hashlib.sha256(canonical_json(payload)).hexdigest(),
                         status="pending", next_attempt_at=utcnow())
    db.add(rec)
    db.flush()
    return rec


def enqueue_evidence_record(db: Session, *, org_id: uuid.UUID, incident: Any, evidence: Any, version: Any,
                            event: EvidenceEvent) -> RegistryRecord:
    rid = uuid.uuid4()
    payload = payloads.evidence_payload(
        record_id=str(rid), incident_id=str(incident.id), evidence_id=str(evidence.id), organization_id=str(org_id),
        version_number=version.version_number, sha256=version.sha256, size_bytes=version.size_bytes,
        event_seq=event.seq, event_hash=event.event_hash, recorded_at=format_timestamp(event.created_at))
    return _new_record(db, org_id=org_id, incident_id=incident.id, subject_type="evidence_version",
                       subject_id=version.id, record_id=rid, payload=payload)


def enqueue_capsule_version(db: Session, *, org_id: uuid.UUID, incident: Any, capsule: Any,
                            version: Any) -> RegistryRecord:
    rid = uuid.uuid4()
    payload = payloads.capsule_payload(
        record_id=str(rid), capsule_id=str(capsule.id), capsule_version=version.version_number,
        incident_reference=incident.reference, organization_id=str(org_id),
        merkle_algorithm=version.merkle_algorithm, merkle_root=version.merkle_root,
        evidence_count=version.evidence_count, manifest_sha256=version.manifest_sha256,
        recorded_at=format_timestamp(version.sealed_at),
    )
    return _new_record(db, org_id=org_id, incident_id=incident.id, subject_type="capsule_version",
                       subject_id=version.id, record_id=rid, payload=payload)


def enqueue_handover_commitment(db: Session, *, org_id: uuid.UUID, incident: Any, handover: Any,
                                payload: dict) -> RegistryRecord:
    """Enqueue the signed commitment as a distinct TAR without mutating the Capsule TAR."""
    return _new_record(db, org_id=org_id, incident_id=incident.id, subject_type="handover_commitment",
                       subject_id=handover.id, record_id=handover.id, payload=payload)


def enqueue_handover_receipt(db: Session, *, org_id: uuid.UUID, incident: Any, handover: Any,
                             receipt_id: uuid.UUID, payload: dict) -> RegistryRecord:
    """Register the receiver's signed receipt as its own TAR, preserving the sender commitment."""
    return _new_record(db, org_id=org_id, incident_id=incident.id, subject_type="handover_receipt",
                       subject_id=handover.id, record_id=receipt_id, payload=payload)


def latest_event(db: Session, incident_id: uuid.UUID) -> Optional[EvidenceEvent]:
    return db.scalar(select(EvidenceEvent).where(EvidenceEvent.chain_key == incident_chain_key(incident_id))
                     .order_by(EvidenceEvent.seq.desc()).limit(1))


def enqueue_checkpoint(db: Session, *, org_id: uuid.UUID, incident: Any) -> Optional[RegistryRecord]:
    """Anchor the CURRENT head of the incident chain in the registry (detects tail truncation)."""
    head = latest_event(db, incident.id)
    if head is None:
        return None
    existing = db.scalar(select(RegistryRecord).where(RegistryRecord.subject_type == "chain_checkpoint",
                                                      RegistryRecord.subject_id == head.id))
    if existing is not None:
        return existing
    rid = uuid.uuid4()
    payload = payloads.checkpoint_payload(
        record_id=str(rid), incident_id=str(incident.id), organization_id=str(org_id), head_seq=head.seq,
        head_hash=head.event_hash, recorded_at=format_timestamp(head.created_at))
    return _new_record(db, org_id=org_id, incident_id=incident.id, subject_type="chain_checkpoint",
                       subject_id=head.id, record_id=rid, payload=payload)


# ---------------------------------------------------------------- worker side
def claim_due(db: Session, now: datetime, limit: int) -> list[RegistryRecord]:
    stmt = (select(RegistryRecord).where(RegistryRecord.status.in_(("pending", "retry_scheduled")),
                                         RegistryRecord.next_attempt_at <= now)
            .order_by(RegistryRecord.next_attempt_at).limit(limit))
    if db.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    return list(db.scalars(stmt).all())


def recover_stuck(db: Session, now: datetime, stuck_seconds: int, policy: RetryPolicy) -> int:
    rows = db.scalars(select(RegistryRecord).where(
        RegistryRecord.status == "submitting", RegistryRecord.last_attempt_at < now - timedelta(seconds=stuck_seconds))).all()
    for r in rows:  # outcome of that attempt is unknown -> counts as ambiguous
        r.status, r.ambiguous_attempts = "retry_scheduled", r.ambiguous_attempts + 1
        r.last_error_code, r.last_error_message = "interrupted", "A previous attempt was interrupted; its outcome is unknown."
        r.next_attempt_at = now + timedelta(seconds=policy.delay_seconds(max(r.attempts, 1)))
    db.commit()
    return len(rows)


def _validate_created(record: RegistryRecord, created: Any) -> None:
    """Reject accepted responses that cannot be tied to our exact evidence/checkpoint payload."""
    if not created.id:
        return  # a receipt-only response remains `submitted`; it is not presented as registered
    try:
        parse_tar_id(created.id)
    except RegistryError as err:
        raise RegistryError("response_invalid", "Registry returned an unsupported TAR identifier.",
                            delivery=Delivery.AMBIGUOUS, status=created.http_status) from err
    if not isinstance(created.version, int) or isinstance(created.version, bool) or created.version < 1 \
            or not isinstance(created.data, dict):
        raise RegistryError("response_invalid", "Registry response is missing the TAR data or version.",
                            delivery=Delivery.AMBIGUOUS, status=created.http_status)
    checksum = normalize_checksum(created.checksum)
    try:
        returned_checksum = "0x" + hashlib.sha256(canonical_json(created.data)).hexdigest()
    except (TypeError, ValueError) as err:
        raise RegistryError("response_invalid", "Registry returned TAR data that cannot be canonicalized.",
                            delivery=Delivery.AMBIGUOUS, status=created.http_status) from err
    if not checksum or checksum != returned_checksum:
        raise RegistryError("response_invalid", "Registry checksum does not match the returned TAR data.",
                            delivery=Delivery.AMBIGUOUS, status=created.http_status)

    expected_record_id = str(record.id)
    if record.subject_type == "evidence_version":
        expected_sha, expected_id = payloads.evidence_claims(record.payload)
        returned_sha, returned_id = payloads.evidence_claims(created.data)
        matches = (expected_sha, expected_id) == (returned_sha, returned_id)
    elif record.subject_type == "capsule_version":
        expected_capsule = payloads.capsule_claims(record.payload)
        returned_capsule = payloads.capsule_claims(created.data)
        matches = expected_capsule[:4] == returned_capsule[:4]
        returned_id = returned_capsule[4]
    elif record.subject_type == "handover_commitment":
        expected = record.payload
        returned = created.data
        matches = (returned.get("type") == "trustmesh.handover-commitment"
                   and returned.get("recordId") == expected.get("recordId") == expected_record_id
                   and returned.get("commitment") == expected.get("commitment")
                   and returned.get("signature") == expected.get("signature"))
        returned_id = returned.get("recordId")
    elif record.subject_type == "handover_receipt":
        expected = record.payload
        returned = created.data
        matches = (returned.get("type") == "trustmesh.handover-receipt"
                   and returned.get("recordId") == expected.get("recordId") == expected_record_id
                   and returned.get("handoverId") == expected.get("handoverId")
                   and returned.get("receipt") == expected.get("receipt")
                   and returned.get("signature") == expected.get("signature"))
        returned_id = returned.get("recordId")
    else:
        expected_seq, expected_hash = payloads.checkpoint_claims(record.payload)
        returned_seq, returned_hash = payloads.checkpoint_claims(created.data)
        matches = (expected_seq, expected_hash) == (returned_seq, returned_hash)
        returned_id = created.data.get("recordId")
    if not matches or returned_id != expected_record_id:
        raise RegistryError("response_invalid", "Registry returned different evidence or checkpoint data.",
                            delivery=Delivery.AMBIGUOUS, status=created.http_status)


def attempt(db: Session, record: RegistryRecord, client: CompellioClient, policy: RetryPolicy) -> None:
    now = utcnow()
    record.status, record.attempts, record.last_attempt_at = "submitting", record.attempts + 1, now
    db.commit()  # claim is durable before any network I/O
    try:
        created = client.create_record(record.payload)
        _validate_created(record, created)
    except RegistryError as err:
        _on_error(record, err, policy)
    except Exception:  # noqa: BLE001 - never leave a row stuck in "submitting" because of a bug
        log.exception("unexpected error while registering %s", record.id)
        _on_error(record, RegistryError("unexpected", "Unexpected error while registering.",
                                        delivery=Delivery.AMBIGUOUS, retryable=True), policy)
    else:
        record.external_id, record.external_receipt = created.id, created.receipt
        record.external_checksum, record.external_version = created.checksum, created.version
        if created.id and created.data is not None:
            # Store the exact TAR payload that the Registry says it anchored (e.g. including a configured @context).
            record.payload = created.data
            record.payload_sha256 = hashlib.sha256(canonical_json(created.data)).hexdigest()
        record.response = created.raw if len(str(created.raw)) < 8000 else {"truncated": True}
        record.registry_endpoint = client.cfg.host_label
        record.last_error_code = record.last_error_message = None
        if created.id:
            record.status, record.registered_at = "registered", utcnow()
        else:  # accepted, but no permanent id yet: NOT registered, NOT verified
            record.status = "submitted"
    db.commit()


def _on_error(record: RegistryRecord, err: RegistryError, policy: RetryPolicy) -> None:
    record.last_error_code, record.last_error_message = err.code[:48], err.message[:500]
    if err.delivery is Delivery.AMBIGUOUS:
        record.ambiguous_attempts += 1
    if policy.should_retry(err, record.attempts):
        record.status = "retry_scheduled"
        record.next_attempt_at = utcnow() + timedelta(seconds=policy.delay_seconds(record.attempts, err.retry_after))
    else:
        record.status = "failed"


def process_due(db: Session, client: CompellioClient, policy: RetryPolicy, *, stuck_seconds: int = 180,
                limit: int = 5, now: Optional[datetime] = None) -> int:
    now = now or utcnow()
    recover_stuck(db, now, stuck_seconds, policy)
    records = claim_due(db, now, limit)
    for record in records:  # sequential on purpose: the open-source registry does not accept concurrent writes
        attempt(db, record, client, policy)
    return len(records)


def retry_now(db: Session, org_id: uuid.UUID, record_id: uuid.UUID) -> RegistryRecord:
    rec = db.scalar(select(RegistryRecord).where(RegistryRecord.id == record_id, RegistryRecord.organization_id == org_id))
    if rec is None:
        raise NotFound("Registry record not found.")
    if rec.status not in ("failed", "retry_scheduled", "pending"):
        raise Conflict("This record cannot be retried in its current state.", code="not_retryable")
    rec.status, rec.next_attempt_at, rec.attempts = "pending", utcnow(), 0
    db.commit()
    return rec


# ---------------------------------------------------------------- read side
def _state_for(err: RegistryError) -> RegistryState:
    if err.code in UNAVAILABLE_CODES:
        return RegistryState.UNAVAILABLE
    if err.code == "not_found":
        return RegistryState.NOT_FOUND
    if err.code == "config_invalid":
        return RegistryState.NOT_CONFIGURED
    return RegistryState.INVALID_RESPONSE


def observe_registry(db: Session, record: Optional[RegistryRecord], client: Optional[CompellioClient]) -> RegistryObservation:
    """What does the registry itself say about this evidence version? Performs a REAL read."""
    if client is None:
        return RegistryObservation(RegistryState.NOT_CONFIGURED)
    if record is None or record.status != "registered" or not record.external_id:
        return RegistryObservation(RegistryState.NOT_REGISTERED)
    try:
        remote = client.read_record(record.external_id, record.external_version)
    except RegistryError as err:
        return RegistryObservation(_state_for(err))
    if remote.id != record.external_id or remote.version != record.external_version or not isinstance(remote.data, dict):
        return RegistryObservation(RegistryState.INVALID_RESPONSE, tar_id=record.external_id,
                                  tar_version=record.external_version)
    if remote.data.get("recordId") != str(record.id):
        return RegistryObservation(RegistryState.INVALID_RESPONSE, tar_id=record.external_id,
                                  tar_version=record.external_version)

    if record.subject_type == "evidence_version":
        sha, _ = payloads.evidence_claims(remote.data)
    else:
        sha = None

    # Hash the complete returned object before judging its claim fields. A
    # returned payload that conflicts with the locally stored hash or chain
    # checksum is an integrity mismatch, not an incomplete response.
    try:
        payload_hash = hashlib.sha256(canonical_json(remote.data)).hexdigest()
    except (TypeError, ValueError):
        return RegistryObservation(RegistryState.INVALID_RESPONSE, tar_id=record.external_id,
                                  tar_version=record.external_version)
    remote_checksum = normalize_checksum(remote.checksum)
    stored_checksum = normalize_checksum(record.external_checksum)
    expected_checksum = "0x" + record.payload_sha256.lower()
    payload_check = "match" if payload_hash == record.payload_sha256 and remote_checksum == expected_checksum \
        and stored_checksum == expected_checksum else "mismatch"
    try:
        blockchain_checksum = client.read_on_chain_checksum(record.external_id, record.external_version)
    except RegistryError:
        blockchain_checksum = None
    blockchain_check = ("not_configured" if client.cfg.blockchain_problems() else "unavailable") \
        if blockchain_checksum is None else ("match" if blockchain_checksum == expected_checksum else "mismatch")
    if payload_check == "match" and blockchain_check == "match":
        record.readback_verified_at = utcnow()
    return RegistryObservation(
        RegistryState.DATA_RETURNED, sha, payload_hash, remote_checksum, blockchain_checksum,
        payload_check, blockchain_check, record.external_id, remote.version)


def fetch_anchors(db: Session, client: Optional[CompellioClient], incident_id: uuid.UUID, limit: int = 10):
    """Chain heads as stored in the registry. Returns (anchors, source)."""
    recs = db.scalars(select(RegistryRecord).where(
        RegistryRecord.incident_id == incident_id, RegistryRecord.subject_type == "chain_checkpoint",
        RegistryRecord.status == "registered").order_by(RegistryRecord.created_at.desc()).limit(limit)).all()
    if not recs:
        return [], "none"
    if client is None:
        return [], "unavailable"
    anchors = []
    for r in recs:
        try:
            remote = client.read_record(r.external_id, r.external_version)
        except RegistryError:
            return anchors, "unavailable"
        if remote.id != r.external_id or remote.version != r.external_version or not isinstance(remote.data, dict):
            return anchors, "invalid"
        try:
            data_hash = hashlib.sha256(canonical_json(remote.data)).hexdigest()
        except (TypeError, ValueError):
            return anchors, "invalid"
        expected_checksum = "0x" + r.payload_sha256.lower()
        registry_checksum = normalize_checksum(remote.checksum)
        stored_checksum = normalize_checksum(r.external_checksum)
        if data_hash != r.payload_sha256 or registry_checksum != expected_checksum or stored_checksum != expected_checksum:
            return anchors, "invalid"
        try:
            chain_checksum = client.read_on_chain_checksum(r.external_id, r.external_version)
        except RegistryError:
            return anchors, "unavailable"
        if chain_checksum != expected_checksum:
            return anchors, "invalid"
        seq, head = payloads.checkpoint_claims(remote.data)
        if seq is None or head is None or remote.data.get("recordId") != str(r.id):
            return anchors, "invalid"
        anchors.append((seq, head))
    return anchors, "registry"


def record_out(r: RegistryRecord) -> dict:
    return {
        "id": r.id, "subject_type": r.subject_type, "subject_id": r.subject_id, "incident_id": r.incident_id,
        "status": r.status, "attempts": r.attempts, "ambiguous_attempts": r.ambiguous_attempts,
        "possible_duplicate": r.ambiguous_attempts > 0 and r.status in ("registered", "submitted", "failed"),
        "next_attempt_at": r.next_attempt_at, "last_attempt_at": r.last_attempt_at,
        "last_error_code": r.last_error_code, "last_error_message": r.last_error_message,
        "external_id": r.external_id, "external_receipt": r.external_receipt, "registry_endpoint": r.registry_endpoint,
        "external_checksum": r.external_checksum, "external_version": r.external_version,
        "registered_at": r.registered_at, "readback_verified_at": r.readback_verified_at, "created_at": r.created_at,
    }


def list_records(db: Session, org_id: uuid.UUID, status: Optional[str], page: int, page_size: int):
    cond = [RegistryRecord.organization_id == org_id]
    if status:
        cond.append(RegistryRecord.status == status)
    total = db.scalar(select(func.count()).select_from(RegistryRecord).where(*cond)) or 0
    rows = db.scalars(select(RegistryRecord).where(*cond).order_by(RegistryRecord.created_at.desc())
                      .offset((page - 1) * page_size).limit(page_size)).all()
    return rows, total


def integration_status(db: Session, settings: Settings, org_id: uuid.UUID) -> dict:
    cfg = settings.compellio_config()
    problems = ["not_configured"] if cfg is None else [*cfg.problems(), *cfg.blockchain_problems()]
    mode = "not_configured" if cfg is None else ("misconfigured" if problems else "configured")
    counts = {s: 0 for s in REGISTRY_STATUSES}
    counts.update({s: n for s, n in db.execute(select(RegistryRecord.status, func.count()).where(
        RegistryRecord.organization_id == org_id).group_by(RegistryRecord.status)).all()})
    scope = RegistryRecord.organization_id == org_id
    last_error = db.execute(select(RegistryRecord.last_error_code, RegistryRecord.last_error_message,
                                   RegistryRecord.last_attempt_at).where(scope, RegistryRecord.last_error_code.is_not(None))
                            .order_by(RegistryRecord.last_attempt_at.desc()).limit(1)).first()
    last_readback = db.scalar(select(func.max(RegistryRecord.readback_verified_at)).where(scope))
    return {
        "mode": mode,
        "problems": problems if mode != "configured" else [],
        "endpoint_host": cfg.host_label if cfg else None,
        "blockchain_endpoint_host": cfg.blockchain_host_label if cfg else None,
        "blockchain_configured": bool(cfg and not cfg.blockchain_problems()),
        "counts": counts,
        "last_registered_at": db.scalar(select(func.max(RegistryRecord.registered_at)).where(scope)),
        "last_readback_verified_at": last_readback,
        "round_trip_verified": last_readback is not None,
        "last_error": ({"code": last_error[0], "message": last_error[1], "at": last_error[2]} if last_error else None),
        "contract": {
            "create_path": cfg.create_path if cfg else None,
            "create_path_basis": "BlockJump Getting Started guide: POST /api/v1/TAR (HTTP 201).",
            "read_path_template": cfg.read_path_template if cfg else None,
            "read_path_basis": "BlockJump Getting Started guide: read a specific version at /api/v1/TAR/version/{id}:{version}.",
            "checksum_method": "ITAR.getChecksum(uint256)",
            "checksum_basis": "Compellio BCBCTI architecture documents the TAR contract checksum interface.",
            "api_key_configured": bool(cfg and cfg.api_key),
            "auth_header_configured": bool(cfg and cfg.api_key_header),
            "auth_basis": "The local Registry/BCBCTI stack has no auth. Hosted Gateway requirements are deployment-specific.",
        },
    }
