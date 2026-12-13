"""Organization-owned key registration and signed, immutable Capsule handovers."""
from __future__ import annotations

import secrets
import uuid
import hashlib
from datetime import timedelta
from typing import Optional

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.canonical import canonical_json
from app.core.chain import format_timestamp
from app.core.clock import utcnow
from app.core.errors import Conflict, NotFound, Unprocessable
from app.core.verification_logic import RegistryState
from app.integrations.compellio import CompellioClient, RegistryError
from app.integrations.compellio.client import normalize_checksum
from app.models import (Evidence, EvidenceCapsule, EvidenceCapsuleVersion, EvidenceHandover,
                        EvidenceVersion, Incident, Organization, OrganizationSigningKey,
                        OrganizationSigningKeyChallenge, RegistryRecord)
from app.modules.audit.service import record_audit, record_incident_event
from app.modules.auth.service import AuthContext
from app.modules.capsules import service as capsule_service
from app.modules.capsules.service import _get_capsule
from app.modules.incidents.service import get_visible
from app.modules.registry import service as registry_service
from app.modules.registry.service import enqueue_handover_commitment
from app.modules.handovers.signatures import decode_key, encode_bytes, key_id, verify_signature
from app.schemas import HandoverVerificationIn

KEY_REGISTRATION_CHALLENGE_TTL = timedelta(minutes=5)


def _lock_signing_key(db: Session, stable_id: str) -> None:
    """Serialize key registration/re-proof for one fingerprint on PostgreSQL."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                   {"key": f"trustmesh-signing-key:{stable_id}"})


def _key_out(key: OrganizationSigningKey) -> dict:
    return {"key_id": key.key_id, "algorithm": key.algorithm, "public_key": key.public_key,
            "display_name": key.display_name, "status": key.status,
            "created_at": key.created_at, "proof_of_possession_verified_at": key.proof_of_possession_verified_at,
            "revoked_at": key.revoked_at}


def create_key_registration_challenge(db: Session, ctx: AuthContext, public_key: str,
                                      display_name: str) -> dict:
    raw = decode_key(public_key)
    stable_id = key_id(raw)
    _lock_signing_key(db, stable_id)
    existing = db.scalar(select(OrganizationSigningKey).where(OrganizationSigningKey.key_id == stable_id))
    if existing is not None:
        if existing.organization_id != ctx.org_id:
            raise Conflict("This public key is already bound to another organization.", code="signing_key_already_bound")
        if existing.status != "active":
            raise Conflict("A revoked signing key cannot be reactivated; register a new key.", code="signing_key_revoked")
        if existing.proof_of_possession_verified_at is not None:
            raise Conflict("This signing key is already registered to this organization.",
                           code="signing_key_already_registered")
    now = utcnow()
    expires_at = now + KEY_REGISTRATION_CHALLENGE_TTL
    challenge_id = uuid.uuid4()
    payload = {
        "schemaVersion": "trustmesh-key-registration-challenge-v1",
        "challengeId": str(challenge_id),
        "organizationId": str(ctx.org_id),
        "requestedByUserId": str(ctx.user.id),
        "operation": "register-signing-key",
        "publicKeyFingerprint": stable_id,
        "issuedAt": format_timestamp(now),
        "expiresAt": format_timestamp(expires_at),
        "nonce": secrets.token_urlsafe(32),
    }
    challenge = OrganizationSigningKeyChallenge(
        id=challenge_id, organization_id=ctx.org_id, key_id=stable_id, public_key=encode_bytes(raw),
        display_name=display_name, challenge_payload=payload, requested_by_user_id=ctx.user.id,
        created_at=now, expires_at=expires_at,
    )
    db.add(challenge)
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                 event_type="organization.signing_key_proof_requested", object_type="organization_signing_key",
                 object_id=stable_id, ip=ctx.ip,
                 payload={"key_id": stable_id, "challenge_id": str(challenge_id),
                          "expires_at": format_timestamp(expires_at)})
    db.commit()
    return {"challenge_id": str(challenge_id), "challenge": payload,
            "expires_at": format_timestamp(expires_at)}


def prove_key_possession(db: Session, ctx: AuthContext, challenge_id: uuid.UUID, signature: str) -> dict:
    challenge = db.scalar(select(OrganizationSigningKeyChallenge).where(
        OrganizationSigningKeyChallenge.id == challenge_id,
        OrganizationSigningKeyChallenge.organization_id == ctx.org_id,
    ).with_for_update())
    if challenge is None or challenge.requested_by_user_id != ctx.user.id:
        raise NotFound("Signing key proof challenge not found.")
    if challenge.consumed_at is not None:
        raise Conflict("This signing key proof challenge has already been used.",
                       code="signing_key_challenge_used")

    now = utcnow()
    if challenge.expires_at <= now:
        challenge.consumed_at = now
        db.commit()
        raise Conflict("This signing key proof challenge has expired; request a new challenge.",
                       code="signing_key_challenge_expired")

    payload = challenge.challenge_payload
    bound = (isinstance(payload, dict)
             and payload.get("schemaVersion") == "trustmesh-key-registration-challenge-v1"
             and payload.get("challengeId") == str(challenge.id)
             and payload.get("organizationId") == str(challenge.organization_id)
             and payload.get("requestedByUserId") == str(challenge.requested_by_user_id)
             and payload.get("operation") == "register-signing-key"
             and payload.get("publicKeyFingerprint") == challenge.key_id
             and payload.get("expiresAt") == format_timestamp(challenge.expires_at))
    try:
        valid_signature = bound and verify_signature(challenge.public_key, signature, payload)
    except Unprocessable:
        valid_signature = False
    if not valid_signature:
        challenge.consumed_at = now
        record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                     event_type="organization.signing_key_proof_failed", object_type="organization_signing_key",
                     object_id=challenge.key_id, ip=ctx.ip,
                     payload={"challenge_id": str(challenge.id), "reason": "invalid_proof"})
        db.commit()
        raise Unprocessable("The signing key proof is invalid; request a fresh challenge.",
                            code="signing_key_proof_invalid")

    _lock_signing_key(db, challenge.key_id)
    existing = db.scalar(select(OrganizationSigningKey).where(
        OrganizationSigningKey.key_id == challenge.key_id).with_for_update())
    if existing is not None:
        if (existing.organization_id != ctx.org_id or existing.status != "active"
                or existing.proof_of_possession_verified_at is not None
                or existing.public_key != challenge.public_key):
            raise Conflict("This signing key has already been registered or revoked.",
                           code="signing_key_already_bound")
        # Upgrade a pre-PoP key only after its holder proves possession of the
        # same public key. Historical signatures keep their original key id.
        existing.proof_of_possession_verified_at = now
        row = existing
    else:
        row = OrganizationSigningKey(
            organization_id=ctx.org_id, key_id=challenge.key_id, algorithm="Ed25519",
            public_key=challenge.public_key, display_name=challenge.display_name,
            status="active", registered_by_user_id=ctx.user.id,
            proof_of_possession_verified_at=now,
        )
    challenge.consumed_at = now
    db.add(row)
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                 event_type="organization.signing_key_registered", object_type="organization_signing_key",
                 object_id=challenge.key_id, ip=ctx.ip,
                 payload={"key_id": challenge.key_id, "algorithm": "Ed25519",
                          "proof_challenge_id": str(challenge.id)})
    db.commit()
    return _key_out(row)


def list_keys(db: Session, ctx: AuthContext) -> list[dict]:
    rows = db.scalars(select(OrganizationSigningKey).where(OrganizationSigningKey.organization_id == ctx.org_id)
                      .order_by(OrganizationSigningKey.created_at)).all()
    return [_key_out(row) for row in rows]


def revoke_key(db: Session, ctx: AuthContext, stable_id: str) -> dict:
    row = db.scalar(select(OrganizationSigningKey).where(OrganizationSigningKey.key_id == stable_id,
                                                           OrganizationSigningKey.organization_id == ctx.org_id)
                    .with_for_update())
    if row is None:
        raise NotFound("Organization signing key not found.")
    if row.status == "active":
        row.status, row.revoked_at = "revoked", utcnow()
        record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                     event_type="organization.signing_key_revoked", object_type="organization_signing_key",
                     object_id=stable_id, ip=ctx.ip, payload={"key_id": stable_id})
        db.commit()
    return _key_out(row)


def _record_for_capsule(db: Session, version: EvidenceCapsuleVersion) -> Optional[RegistryRecord]:
    return db.scalar(select(RegistryRecord).where(RegistryRecord.subject_type == "capsule_version",
                                                  RegistryRecord.subject_id == version.id))


def _anchor_check(db: Session, client: Optional[CompellioClient], record: Optional[RegistryRecord]) -> tuple[str, Optional[dict]]:
    if client is None:
        return "unavailable", None
    if record is None or record.status != "registered":
        return "pending", None
    try:
        local_payload_checksum = hashlib.sha256(canonical_json(record.payload)).hexdigest()
    except (TypeError, ValueError):
        return "invalid", {"state": "invalid_response", "payload_check": "mismatch",
                            "blockchain_check": "not_checked", "tar_id": record.external_id,
                            "tar_version": record.external_version}
    if local_payload_checksum != record.payload_sha256:
        return "invalid", {"state": "data_returned", "payload_check": "mismatch",
                            "blockchain_check": "not_checked", "tar_id": record.external_id,
                            "tar_version": record.external_version}
    observation = registry_service.observe_registry(db, record, client)
    result = {"state": observation.state.value, "tar_id": observation.tar_id,
              "tar_version": observation.tar_version, "registry_checksum": observation.registry_checksum,
              "blockchain_checksum": observation.blockchain_checksum,
              "payload_check": observation.payload_check, "blockchain_check": observation.blockchain_check}
    if observation.state is RegistryState.DATA_RETURNED and observation.payload_check == "match" \
            and observation.blockchain_check == "match":
        try:
            remote = client.read_record(record.external_id, record.external_version)
        except RegistryError:
            result["state"] = "unavailable"
            result["payload_check"] = "not_confirmed"
            return "unavailable", result
        expected_checksum = "0x" + local_payload_checksum
        exact = (remote.id == record.external_id and remote.version == record.external_version
                 and remote.data == record.payload
                 and normalize_checksum(remote.checksum) == expected_checksum
                 and normalize_checksum(record.external_checksum) == expected_checksum)
        if not exact:
            result.update({"state": "data_returned", "payload_check": "mismatch"})
            return "invalid", result
        return "verified", result
    if observation.state is RegistryState.DATA_RETURNED and (observation.payload_check == "mismatch"
                                                               or observation.blockchain_check == "mismatch"):
        return "invalid", result
    if observation.state is RegistryState.INVALID_RESPONSE:
        return "invalid", result
    return "unavailable", result


def create_handover(db: Session, ctx: AuthContext, capsule_id: uuid.UUID,
                    version_number: int, receiver_organization_id: uuid.UUID, sender_key_id: str,
                    idempotency_key: uuid.UUID, client: Optional[CompellioClient]) -> dict:
    previous = db.scalar(select(EvidenceHandover).where(
        EvidenceHandover.sender_organization_id == ctx.org_id,
        EvidenceHandover.idempotency_key == idempotency_key))
    if previous is not None:
        if (previous.capsule_id, previous.commitment_payload.get("capsuleVersion"),
                previous.receiver_organization_id, previous.sender_key_id) != (
                capsule_id, version_number, receiver_organization_id, sender_key_id):
            raise Conflict("This idempotency key was already used for a different handover.",
                           code="handover_idempotency_conflict")
        return handover_out(db, previous)

    capsule, incident = _get_capsule(db, ctx, capsule_id)
    if receiver_organization_id != incident.notified_organization_id:
        raise Unprocessable("The handover recipient must be the organization notified on this incident.",
                            code="handover_recipient_mismatch")
    receiver = db.get(Organization, receiver_organization_id)
    if receiver is None or receiver.status != "active":
        raise NotFound("The receiving organization was not found.")
    version = db.scalar(select(EvidenceCapsuleVersion).where(EvidenceCapsuleVersion.capsule_id == capsule.id,
                                                              EvidenceCapsuleVersion.version_number == version_number))
    if version is None:
        raise NotFound("The sealed Capsule version was not found.")
    if version.evidence_count < 1:
        raise Unprocessable("An empty Capsule cannot be handed over.", code="capsule_empty")
    sender_key = db.scalar(select(OrganizationSigningKey).where(
        OrganizationSigningKey.key_id == sender_key_id,
        OrganizationSigningKey.organization_id == ctx.org_id,
        OrganizationSigningKey.status == "active",
        OrganizationSigningKey.proof_of_possession_verified_at.is_not(None)))
    if sender_key is None:
        raise Unprocessable("An active sender signing key registered to this organization is required.",
                            code="sender_key_unavailable")

    anchor_state, anchor = _anchor_check(db, client, _record_for_capsule(db, version))
    if anchor_state == "pending":
        raise Conflict("The exact Capsule version must be registered before a handover can be created.",
                       code="capsule_anchor_pending")
    if anchor_state == "invalid":
        raise Conflict("The Capsule Registry or blockchain anchor did not verify.", code="capsule_anchor_invalid")
    if anchor_state != "verified":
        raise Conflict("The Capsule Registry and blockchain anchor could not be verified.",
                       code="capsule_anchor_unavailable")

    handover_id = uuid.uuid4()
    nonce = secrets.token_urlsafe(24)
    issued_at = utcnow()
    payload = {
        "schema": "trustmesh.handover-commitment.v1",
        "purpose": "trustmesh:handover:v1",
        "handoverId": str(handover_id),
        "capsuleId": str(capsule.id),
        "capsuleVersion": version.version_number,
        "senderOrganizationId": str(ctx.org_id),
        "receiverOrganizationId": str(receiver.id),
        "manifestSha256": version.manifest_sha256,
        "merkleAlgorithm": version.merkle_algorithm,
        "merkleRoot": version.merkle_root,
        "evidenceItemCount": version.evidence_count,
        "senderKeyId": sender_key.key_id,
        "issuedAt": format_timestamp(issued_at),
        "nonce": nonce,
    }
    canonical_json(payload)  # fail closed before persisting a value that cannot be signed
    handover = EvidenceHandover(
        id=handover_id, incident_id=incident.id, capsule_id=capsule.id, capsule_version_id=version.id,
        sender_organization_id=ctx.org_id, receiver_organization_id=receiver.id, sender_key_id=sender_key.key_id,
        status="draft", commitment_nonce=nonce, idempotency_key=idempotency_key,
        commitment_payload=payload, created_by_user_id=ctx.user.id, created_at=issued_at)
    db.add(handover)
    record_incident_event(db, incident.id, event_type="handover.draft_created", actor_user_id=ctx.user.id,
                          organization_id=ctx.org_id, object_type="evidence_handover", object_id=handover_id,
                          payload={"handover_id": handover_id, "capsule_id": capsule.id,
                                   "capsule_version": version_number, "receiver_organization_id": receiver.id,
                                   "manifest_sha256": version.manifest_sha256, "merkle_root": version.merkle_root},
                          visibility="both")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="handover.draft_created",
                 object_type="evidence_handover", object_id=handover_id, ip=ctx.ip,
                 payload={"incident_id": incident.id, "receiver_organization_id": receiver.id})
    db.commit()
    db.refresh(handover)
    return handover_out(db, handover, capsule_anchor=anchor)


def sign_handover(db: Session, ctx: AuthContext, handover_id: uuid.UUID, signature: str,
                  client: Optional[CompellioClient]) -> dict:
    handover = db.scalar(select(EvidenceHandover).where(EvidenceHandover.id == handover_id,
                                                         EvidenceHandover.sender_organization_id == ctx.org_id)
                          .with_for_update())
    if handover is None:
        raise NotFound("Handover not found.")
    if handover.sender_signature == signature and handover.status in (
            "pending_registry", "pending_acknowledgment", "verification_incomplete", "revoked"):
        return handover_out(db, handover)
    if handover.status != "draft" or handover.sender_signature is not None:
        raise Conflict("Only an unsigned handover draft can be signed.", code="handover_not_signable")
    key = db.scalar(select(OrganizationSigningKey).where(OrganizationSigningKey.key_id == handover.sender_key_id,
                                                          OrganizationSigningKey.organization_id == ctx.org_id,
                                                          OrganizationSigningKey.status == "active",
                                                          OrganizationSigningKey.proof_of_possession_verified_at.is_not(None)))
    if key is None:
        raise Conflict("The sender signing key is unavailable or revoked.", code="sender_key_unavailable")
    if not verify_signature(key.public_key, signature, handover.commitment_payload):
        raise Unprocessable("The sender signature does not match the exact canonical handover commitment.",
                            code="sender_signature_invalid")

    capsule_version = db.get(EvidenceCapsuleVersion, handover.capsule_version_id)
    capsule_state, _ = _anchor_check(db, client, _record_for_capsule(db, capsule_version))
    if capsule_state != "verified":
        code = "capsule_anchor_invalid" if capsule_state == "invalid" else "capsule_anchor_unavailable"
        raise Conflict("The exact Capsule version Registry and blockchain anchor must still verify before signing.",
                       code=code)

    registry_payload = {
        "type": "trustmesh.handover-commitment",
        "schemaVersion": "1.0",
        "recordId": str(handover.id),
        "commitment": handover.commitment_payload,
        "signature": {"algorithm": "Ed25519", "keyId": key.key_id,
                      "publicKey": key.public_key, "value": signature},
    }
    incident = db.get(Incident, handover.incident_id)
    record = enqueue_handover_commitment(db, org_id=ctx.org_id, incident=incident,
                                         handover=handover, payload=registry_payload)
    handover.sender_signature = signature
    handover.signed_at = utcnow()
    handover.status = "pending_registry"
    record_incident_event(db, handover.incident_id, event_type="handover.commitment_signed",
                          actor_user_id=ctx.user.id, organization_id=ctx.org_id,
                          object_type="evidence_handover", object_id=handover.id,
                          payload={"handover_id": handover.id, "sender_key_id": key.key_id,
                                   "commitment_sha256": hashlib.sha256(canonical_json(handover.commitment_payload)).hexdigest(),
                                   "registry_record_id": record.id}, visibility="both")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="handover.commitment_signed",
                 object_type="evidence_handover", object_id=handover.id, ip=ctx.ip,
                 payload={"registry_record_id": record.id, "sender_key_id": key.key_id})
    db.commit()
    db.refresh(handover)
    return handover_out(db, handover)


def _advance_registered(db: Session, handover: EvidenceHandover, client: Optional[CompellioClient],
                        ctx: AuthContext) -> tuple[Optional[dict], Optional[dict], Optional[dict]]:
    record = db.scalar(select(RegistryRecord).where(RegistryRecord.subject_type == "handover_commitment",
                                                     RegistryRecord.subject_id == handover.id))
    commitment_state, commitment_anchor = _anchor_check(db, client, record)
    capsule_version = db.get(EvidenceCapsuleVersion, handover.capsule_version_id)
    capsule_state, capsule_anchor = _anchor_check(
        db, client, _record_for_capsule(db, capsule_version) if capsule_version else None)
    receipt_record = db.scalar(select(RegistryRecord).where(
        RegistryRecord.subject_type == "handover_receipt", RegistryRecord.subject_id == handover.id))
    receipt_state, receipt_anchor = _anchor_check(db, client, receipt_record)
    pending_statuses = ("pending_registry", "pending_acknowledgment", "receipt_pending_registry")
    if (commitment_state == "invalid" or capsule_state == "invalid") and handover.status in pending_statuses:
        handover.status = "verification_incomplete"
        record_incident_event(db, handover.incident_id, event_type="handover.anchor_verification_failed",
                              actor_user_id=ctx.user.id, organization_id=ctx.org_id,
                              object_type="evidence_handover", object_id=handover.id,
                              payload={"handover_id": handover.id, "commitment_anchor": commitment_anchor,
                                       "capsule_anchor": capsule_anchor}, visibility="both")
        record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                     event_type="handover.anchor_verification_failed", object_type="evidence_handover",
                     object_id=handover.id, ip=ctx.ip,
                     payload={"commitment_anchor": commitment_anchor, "capsule_anchor": capsule_anchor})
        db.commit()
    elif (commitment_state == "verified" and capsule_state == "verified"
          and handover.status == "pending_registry"):
        handover.status = "pending_acknowledgment"
        record_incident_event(db, handover.incident_id, event_type="handover.commitment_anchored",
                              actor_user_id=ctx.user.id, organization_id=ctx.org_id,
                              object_type="evidence_handover", object_id=handover.id,
                              payload={"handover_id": handover.id,
                                       "commitment_tar_id": commitment_anchor["tar_id"],
                                       "commitment_tar_version": commitment_anchor["tar_version"],
                                       "commitment_registry_checksum": commitment_anchor["registry_checksum"],
                                       "capsule_tar_id": capsule_anchor["tar_id"],
                                       "capsule_tar_version": capsule_anchor["tar_version"]}, visibility="both")
        record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="handover.commitment_anchored",
                     object_type="evidence_handover", object_id=handover.id, ip=ctx.ip,
                     payload={"commitment_tar_id": commitment_anchor["tar_id"],
                              "capsule_tar_id": capsule_anchor["tar_id"]})
        db.commit()
    elif (handover.status == "receipt_pending_registry" and receipt_state == "invalid"):
        handover.status = "verification_incomplete"
        record_incident_event(db, handover.incident_id, event_type="handover.receipt_anchor_verification_failed",
                              actor_user_id=ctx.user.id, organization_id=ctx.org_id,
                              object_type="evidence_handover", object_id=handover.id,
                              payload={"handover_id": handover.id, "receipt_anchor": receipt_anchor},
                              visibility="both")
        record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                     event_type="handover.receipt_anchor_verification_failed", object_type="evidence_handover",
                     object_id=handover.id, ip=ctx.ip, payload={"receipt_anchor": receipt_anchor})
        db.commit()
    elif (handover.status == "receipt_pending_registry"
          and commitment_state == "verified" and capsule_state == "verified"
          and receipt_state == "verified" and receipt_record is not None
          and _receiver_receipt_is_valid(db, handover, receipt_record)):
        decision = handover.receiver_receipt_payload.get("outcome")
        handover.status = "accepted" if decision == "ACCEPTED" else "rejected"
        event_type = "handover.receiver_accepted" if decision == "ACCEPTED" else "handover.receiver_rejected"
        record_incident_event(db, handover.incident_id, event_type=event_type,
                              actor_user_id=ctx.user.id, organization_id=ctx.org_id,
                              object_type="evidence_handover", object_id=handover.id,
                              payload={"handover_id": handover.id,
                                       "receipt_id": handover.receiver_receipt_payload.get("receiptId"),
                                       "receipt_tar_id": receipt_record.external_id,
                                       "receipt_tar_version": receipt_record.external_version,
                                       "receipt_registry_checksum": receipt_record.external_checksum,
                                       "verification_summary_sha256": handover.receiver_receipt_payload.get(
                                           "verificationSummarySha256")}, visibility="both")
        record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type=event_type,
                     object_type="evidence_handover", object_id=handover.id, ip=ctx.ip,
                     payload={"receipt_id": handover.receiver_receipt_payload.get("receiptId"),
                              "receipt_tar_id": receipt_record.external_id,
                              "receipt_tar_version": receipt_record.external_version,
                              "outcome": decision})
        db.commit()
    elif (handover.status == "receipt_pending_registry" and receipt_state == "verified"
          and commitment_state == "verified" and capsule_state == "verified"
          and receipt_record is not None):
        handover.status = "verification_incomplete"
        record_incident_event(db, handover.incident_id, event_type="handover.receipt_signature_verification_failed",
                              actor_user_id=ctx.user.id, organization_id=ctx.org_id,
                              object_type="evidence_handover", object_id=handover.id,
                              payload={"handover_id": handover.id, "receipt_tar_id": receipt_record.external_id},
                              visibility="both")
        record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                     event_type="handover.receipt_signature_verification_failed",
                     object_type="evidence_handover", object_id=handover.id, ip=ctx.ip,
                     payload={"receipt_tar_id": receipt_record.external_id})
        db.commit()
    return commitment_anchor, capsule_anchor, receipt_anchor


def _receiver_receipt_is_valid(db: Session, handover: EvidenceHandover, record: RegistryRecord) -> bool:
    payload, summary = handover.receiver_receipt_payload, handover.receiver_verification_summary
    if not isinstance(payload, dict) or not isinstance(summary, dict) or handover.receiver_signed_at is None:
        return False
    key = db.scalar(select(OrganizationSigningKey).where(
        OrganizationSigningKey.key_id == handover.receiver_key_id,
        OrganizationSigningKey.organization_id == handover.receiver_organization_id))
    if key is None or handover.receiver_signature is None:
        return False
    if key.status != "active" and (key.revoked_at is None or handover.receiver_signed_at >= key.revoked_at):
        return False
    if (record.payload.get("receipt") != payload
            or record.payload.get("recordId") != payload.get("receiptId")
            or record.payload.get("handoverId") != str(handover.id)
            or record.payload.get("signature", {}).get("value") != handover.receiver_signature
            or record.payload.get("signature", {}).get("keyId") != key.key_id
            or payload.get("verificationSummarySha256") != hashlib.sha256(canonical_json(summary)).hexdigest()
            or payload.get("receiverKeyId") != key.key_id):
        return False
    if payload.get("outcome") == "ACCEPTED" and any(
            item.get("file_integrity") != "match" or item.get("merkle_proof") != "match"
            for item in summary.get("items", [])):
        return False
    try:
        return verify_signature(key.public_key, handover.receiver_signature, payload)
    except Unprocessable:
        return False


def handover_out(db: Session, handover: EvidenceHandover, *, capsule_anchor: Optional[dict] = None,
                 commitment_anchor: Optional[dict] = None, receipt_anchor: Optional[dict] = None) -> dict:
    key = db.scalar(select(OrganizationSigningKey).where(OrganizationSigningKey.key_id == handover.sender_key_id))
    record = db.scalar(select(RegistryRecord).where(RegistryRecord.subject_type == "handover_commitment",
                                                    RegistryRecord.subject_id == handover.id))
    capsule_version = db.get(EvidenceCapsuleVersion, handover.capsule_version_id)
    capsule_record = _record_for_capsule(db, capsule_version) if capsule_version else None
    receipt_record = db.scalar(select(RegistryRecord).where(RegistryRecord.subject_type == "handover_receipt",
                                                            RegistryRecord.subject_id == handover.id))
    if capsule_anchor is None and capsule_record is not None:
        capsule_anchor = {"status": capsule_record.status, "tar_id": capsule_record.external_id,
                          "tar_version": capsule_record.external_version,
                          "registry_checksum": capsule_record.external_checksum,
                          "readback_verified_at": capsule_record.readback_verified_at}
    if commitment_anchor is None and record is not None:
        commitment_anchor = {"status": record.status, "tar_id": record.external_id,
                             "tar_version": record.external_version,
                             "registry_checksum": record.external_checksum,
                             "readback_verified_at": record.readback_verified_at}
    if receipt_anchor is None and receipt_record is not None:
        receipt_anchor = {"status": receipt_record.status, "tar_id": receipt_record.external_id,
                          "tar_version": receipt_record.external_version,
                          "registry_checksum": receipt_record.external_checksum,
                          "readback_verified_at": receipt_record.readback_verified_at}
    receiver_key = db.scalar(select(OrganizationSigningKey).where(
        OrganizationSigningKey.key_id == handover.receiver_key_id)) if handover.receiver_key_id else None
    return {
        "id": handover.id, "status": handover.status,
        "incident_id": handover.incident_id, "capsule_id": handover.capsule_id,
        "capsule_version_id": handover.capsule_version_id,
        "sender_organization_id": handover.sender_organization_id,
        "receiver_organization_id": handover.receiver_organization_id,
        "commitment": handover.commitment_payload,
        "signature": {"algorithm": "Ed25519", "key_id": handover.sender_key_id,
                      "public_key": key.public_key if key else None, "value": handover.sender_signature},
        "capsule_anchor": capsule_anchor,
        "commitment_anchor": commitment_anchor,
        "receiver_verification": handover.receiver_verification_summary,
        "receiver_receipt": ({"payload": handover.receiver_receipt_payload,
                              "signature": {"algorithm": "Ed25519", "key_id": handover.receiver_key_id,
                                            "public_key": receiver_key.public_key if receiver_key else None,
                                            "value": handover.receiver_signature}}
                             if handover.receiver_receipt_payload is not None else None),
        "receipt_anchor": receipt_anchor,
        "created_at": handover.created_at, "signed_at": handover.signed_at,
    }


def list_handovers(db: Session, ctx: AuthContext) -> dict:
    rows = db.scalars(select(EvidenceHandover).where(
        (EvidenceHandover.sender_organization_id == ctx.org_id)
        | (EvidenceHandover.receiver_organization_id == ctx.org_id)
    ).order_by(EvidenceHandover.created_at.desc()).limit(100)).all()
    return {"items": [handover_out(db, row) for row in rows]}


def get_handover(db: Session, ctx: AuthContext, handover_id: uuid.UUID,
                 client: Optional[CompellioClient]) -> dict:
    handover = db.scalar(select(EvidenceHandover).where(
        EvidenceHandover.id == handover_id,
        (EvidenceHandover.sender_organization_id == ctx.org_id)
        | (EvidenceHandover.receiver_organization_id == ctx.org_id)))
    if handover is None:
        raise NotFound("Handover not found.")
    commitment_anchor, capsule_anchor, receipt_anchor = _advance_registered(db, handover, client, ctx)
    return handover_out(db, handover, capsule_anchor=capsule_anchor,
                        commitment_anchor=commitment_anchor, receipt_anchor=receipt_anchor)


def _bundle_anchor(db: Session, client: Optional[CompellioClient], subject_type: str,
                   subject_id: uuid.UUID) -> dict:
    record = db.scalar(select(RegistryRecord).where(RegistryRecord.subject_type == subject_type,
                                                    RegistryRecord.subject_id == subject_id))
    state, observed = _anchor_check(db, client, record)
    result = {**(observed or {}), "record_id": str(record.id) if record else None,
              "state": state, "registry_payload": None,
              "readback_verified_at": record.readback_verified_at if record else None}
    if client is None or record is None or record.status != "registered" or state != "verified":
        return result
    try:
        remote = client.read_record(record.external_id, record.external_version)
        chain_checksum = normalize_checksum(client.read_on_chain_checksum(record.external_id, record.external_version))
        remote_checksum = normalize_checksum(remote.checksum)
        payload_checksum = "0x" + hashlib.sha256(canonical_json(remote.data)).hexdigest()
        exact = (remote.id == record.external_id and remote.version == record.external_version
                 and remote.data == record.payload and remote_checksum == payload_checksum
                 and remote_checksum == normalize_checksum(record.external_checksum)
                 and payload_checksum == "0x" + record.payload_sha256.lower()
                 and chain_checksum == payload_checksum)
        result.update({"registry_payload": remote.data, "registry_checksum": remote_checksum,
                      "blockchain_checksum": chain_checksum, "state": "verified" if exact else "invalid",
                      "payload_check": "match" if remote.data == record.payload and remote_checksum == payload_checksum else "mismatch",
                      "blockchain_check": "match" if chain_checksum == payload_checksum else "mismatch",
                      "readback_verified_at": record.readback_verified_at})
    except RegistryError:
        result["state"] = "unavailable"
    return result


def handover_bundle(db: Session, ctx: AuthContext, handover_id: uuid.UUID,
                    client: Optional[CompellioClient]) -> dict:
    handover = db.scalar(select(EvidenceHandover).where(
        EvidenceHandover.id == handover_id,
        (EvidenceHandover.sender_organization_id == ctx.org_id)
        | (EvidenceHandover.receiver_organization_id == ctx.org_id)))
    if handover is None:
        raise NotFound("Handover not found.")
    commitment_anchor, capsule_anchor, receipt_anchor = _advance_registered(db, handover, client, ctx)
    capsule, version, _, tree = _capsule_for_handover(db, ctx, handover)
    capsule_tar = _bundle_anchor(db, client, "capsule_version", version.id)
    commitment_tar = _bundle_anchor(db, client, "handover_commitment", handover.id)
    receipt_tar = _bundle_anchor(db, client, "handover_receipt", handover.id) \
        if handover.receiver_receipt_payload is not None else None
    items = []
    for leaf in tree.leaves:
        version_id = uuid.UUID(leaf["evidenceVersionId"])
        evidence_version = db.get(EvidenceVersion, version_id)
        items.append({"leaf": leaf, "proof": tree.proof(str(version_id)),
                      "filename": evidence_version.original_filename if evidence_version else None})
    return {
        "schema": "trustmesh.handover-verification-bundle.v1",
        "generated_at": utcnow(),
        "handover": handover_out(db, handover, capsule_anchor=capsule_anchor,
                                 commitment_anchor=commitment_anchor, receipt_anchor=receipt_anchor),
        "capsule": {"id": capsule.id, "version": version.version_number,
                    "manifest": version.manifest_json, "manifest_sha256": version.manifest_sha256,
                    "merkle_algorithm": version.merkle_algorithm, "merkle_root": version.merkle_root,
                    "evidence_count": version.evidence_count, "items": items},
        "registry_readbacks": {"capsule": capsule_tar, "sender_commitment": commitment_tar,
                               "receiver_receipt": receipt_tar},
        "verification_scope": "This export contains signed claims, file hashes, proofs, and observed Registry read-backs. "
                              "The independent verifier checks local files and signatures; use --live to re-read Registry and chain.",
    }


def _receiver_handover(db: Session, ctx: AuthContext, handover_id: uuid.UUID) -> EvidenceHandover:
    handover = db.scalar(select(EvidenceHandover).where(
        EvidenceHandover.id == handover_id,
        EvidenceHandover.receiver_organization_id == ctx.org_id))
    if handover is None:
        raise NotFound("Handover not found.")
    return handover


def _sender_signature_is_valid(db: Session, handover: EvidenceHandover) -> bool:
    key = db.scalar(select(OrganizationSigningKey).where(
        OrganizationSigningKey.key_id == handover.sender_key_id,
        OrganizationSigningKey.organization_id == handover.sender_organization_id))
    if key is None or handover.signed_at is None or handover.sender_signature is None:
        return False
    if key.status != "active" and (key.revoked_at is None or handover.signed_at >= key.revoked_at):
        return False
    try:
        return verify_signature(key.public_key, handover.sender_signature, handover.commitment_payload)
    except Unprocessable:
        return False


def _live_sender_anchors(db: Session, handover: EvidenceHandover,
                         client: Optional[CompellioClient]) -> tuple[dict, dict]:
    commitment_record = db.scalar(select(RegistryRecord).where(
        RegistryRecord.subject_type == "handover_commitment", RegistryRecord.subject_id == handover.id))
    capsule_version = db.get(EvidenceCapsuleVersion, handover.capsule_version_id)
    capsule_record = _record_for_capsule(db, capsule_version) if capsule_version else None
    commitment_state, commitment_anchor = _anchor_check(db, client, commitment_record)
    capsule_state, capsule_anchor = _anchor_check(db, client, capsule_record)
    if commitment_state != "verified" or capsule_state != "verified":
        if "invalid" in (commitment_state, capsule_state):
            raise Conflict("The sender commitment or Capsule anchor failed live verification.",
                           code="handover_anchor_invalid")
        raise Conflict("The sender commitment and Capsule anchors must be available and verified first.",
                       code="handover_anchor_unavailable")
    return commitment_anchor, capsule_anchor


def _capsule_for_handover(db: Session, ctx: AuthContext, handover: EvidenceHandover):
    capsule = db.scalar(select(EvidenceCapsule).where(
        EvidenceCapsule.id == handover.capsule_id,
        EvidenceCapsule.organization_id == handover.sender_organization_id))
    version = db.scalar(select(EvidenceCapsuleVersion).where(
        EvidenceCapsuleVersion.id == handover.capsule_version_id,
        EvidenceCapsuleVersion.capsule_id == handover.capsule_id))
    if capsule is None or version is None:
        raise Conflict("The immutable Capsule version is unavailable.", code="capsule_version_missing")
    incident, _ = get_visible(db, ctx.org_id, handover.incident_id)
    tree = capsule_service._validated_manifest_tree(capsule, version, incident)
    return capsule, version, incident, tree


def handover_package(db: Session, ctx: AuthContext, handover_id: uuid.UUID,
                     client: Optional[CompellioClient]) -> dict:
    handover = _receiver_handover(db, ctx, handover_id)
    _advance_registered(db, handover, client, ctx)
    if handover.status != "pending_acknowledgment" or handover.receiver_signature is not None:
        if handover.status == "pending_registry":
            raise Conflict("The sender commitment and Capsule Registry read-backs are not yet available.",
                           code="handover_anchor_unavailable")
        if handover.status == "verification_incomplete":
            raise Conflict("The sender commitment or Capsule anchor failed verification.",
                           code="handover_anchor_invalid")
        raise Conflict("This handover is not awaiting receiver verification.", code="handover_not_receivable")
    _live_sender_anchors(db, handover, client)
    capsule, version, _, tree = _capsule_for_handover(db, ctx, handover)
    items = []
    for leaf in tree.leaves:
        evidence_id, version_id = uuid.UUID(leaf["evidenceId"]), uuid.UUID(leaf["evidenceVersionId"])
        evidence = db.scalar(select(Evidence).where(
            Evidence.id == evidence_id, Evidence.incident_id == handover.incident_id,
            Evidence.owner_organization_id == handover.sender_organization_id,
            Evidence.visibility == "shared"))
        evidence_version = db.scalar(select(EvidenceVersion).where(
            EvidenceVersion.id == version_id, EvidenceVersion.evidence_id == evidence_id))
        if evidence is None or evidence_version is None:
            raise Conflict("Every Capsule file must be explicitly shared before receiver verification.",
                           code="handover_package_not_shared")
        proof = tree.proof(str(version_id))
        items.append({"leaf": leaf, "proof": proof, "filename": evidence_version.original_filename,
                      "download_url": f"/api/evidence/{evidence_id}/versions/{version_id}/download"})
    record_incident_event(db, handover.incident_id, event_type="handover.package_accessed",
                          actor_user_id=ctx.user.id, organization_id=ctx.org_id,
                          object_type="evidence_handover", object_id=handover.id,
                          payload={"handover_id": handover.id, "capsule_id": capsule.id,
                                   "capsule_version": version.version_number,
                                   "item_count": len(items)}, visibility="both")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="handover.package_accessed",
                 object_type="evidence_handover", object_id=handover.id, ip=ctx.ip,
                 payload={"capsule_id": capsule.id, "capsule_version": version.version_number,
                          "item_count": len(items)})
    db.commit()
    return {"handover_id": handover.id, "capsule_id": capsule.id,
            "capsule_version": version.version_number, "manifest": version.manifest_json,
            "manifest_sha256": version.manifest_sha256, "merkle_algorithm": version.merkle_algorithm,
            "merkle_root": version.merkle_root, "items": items,
            "sender_commitment": handover.commitment_payload,
            "sender_signature": {"algorithm": "Ed25519", "key_id": handover.sender_key_id,
                                 "public_key": db.scalar(select(OrganizationSigningKey.public_key).where(
                                     OrganizationSigningKey.key_id == handover.sender_key_id)),
                                 "value": handover.sender_signature}}


def prepare_receiver_receipt(db: Session, ctx: AuthContext, handover_id: uuid.UUID,
                             body: HandoverVerificationIn, client: Optional[CompellioClient]) -> dict:
    handover = _receiver_handover(db, ctx, handover_id)
    _advance_registered(db, handover, client, ctx)
    if handover.status != "pending_acknowledgment" or handover.receiver_signature is not None:
        if handover.status == "pending_registry":
            raise Conflict("The sender commitment and Capsule Registry read-backs are not yet available.",
                           code="handover_anchor_unavailable")
        if handover.status == "verification_incomplete":
            raise Conflict("The sender commitment or Capsule anchor failed verification.",
                           code="handover_anchor_invalid")
        raise Conflict("This handover is not awaiting receiver verification.", code="handover_not_receivable")
    receiver_key = db.scalar(select(OrganizationSigningKey).where(
        OrganizationSigningKey.key_id == body.receiver_key_id,
        OrganizationSigningKey.organization_id == ctx.org_id,
        OrganizationSigningKey.status == "active",
        OrganizationSigningKey.proof_of_possession_verified_at.is_not(None)))
    if receiver_key is None:
        raise Conflict("An active receiver signing key registered to this organization is required.",
                       code="receiver_key_unavailable")
    if not _sender_signature_is_valid(db, handover):
        raise Conflict("The sender signature or its organization key binding did not verify.",
                       code="sender_signature_invalid")
    commitment_anchor, capsule_anchor = _live_sender_anchors(db, handover, client)
    capsule, version, _, tree = _capsule_for_handover(db, ctx, handover)
    expected = {leaf["evidenceVersionId"]: leaf for leaf in tree.leaves}
    submitted = {str(check.evidence_version_id): check for check in body.files}
    if len(submitted) != len(body.files) or set(submitted) != set(expected):
        raise Unprocessable("Submit one received-file hash and size for every exact Capsule item.",
                            code="receiver_file_set_mismatch")

    item_results = []
    for identity in sorted(expected):
        leaf, check = expected[identity], submitted[identity]
        proof = tree.proof(identity)
        proof_valid = capsule_service.verify_proof(leaf, proof, version.merkle_root)
        file_match = (check.sha256 == leaf["sha256"] and check.size_bytes == leaf["sizeBytes"]
                      and check.error_code is None)
        item_results.append({"evidence_id": leaf["evidenceId"], "evidence_version_id": identity,
                             "expected_sha256": leaf["sha256"], "received_sha256": check.sha256,
                             "expected_size_bytes": leaf["sizeBytes"], "received_size_bytes": check.size_bytes,
                             "error_code": check.error_code,
                             "merkle_proof": "match" if proof_valid else "mismatch",
                             "file_integrity": "match" if file_match else "mismatch"})
    all_files_match = all(item["file_integrity"] == "match" and item["merkle_proof"] == "match"
                          for item in item_results)
    if body.decision == "accepted" and not all_files_match:
        failed = [item["evidence_version_id"] for item in item_results
                  if item["file_integrity"] != "match" or item["merkle_proof"] != "match"]
        raise Unprocessable("The received package contains files that do not match the sealed Capsule.",
                            code="receiver_verification_failed", details=failed)

    decision = body.decision.upper()
    summary = {
        "schema": "trustmesh.receiver-verification-summary.v1",
        "decision": decision,
        "items": item_results,
        "checks": {"manifest": "match", "merkle_tree": "match", "sender_signature": "match",
                   "capsule_registry": "match", "commitment_registry": "match"},
        "rejection_reason": body.rejection_reason if decision == "REJECTED" else None,
    }
    now = utcnow()
    expires_at = now + timedelta(minutes=15)
    summary_sha256 = hashlib.sha256(canonical_json(summary)).hexdigest()
    payload = {
        "schema": "trustmesh.handover-receipt.v1",
        "purpose": "trustmesh:handover-receipt:v1",
        "receiptId": str(uuid.uuid4()),
        "handoverId": str(handover.id),
        "capsuleId": str(capsule.id),
        "capsuleVersion": version.version_number,
        "senderOrganizationId": str(handover.sender_organization_id),
        "receiverOrganizationId": str(handover.receiver_organization_id),
        "manifestSha256": version.manifest_sha256,
        "merkleRoot": version.merkle_root,
        "senderCommitmentSha256": hashlib.sha256(canonical_json(handover.commitment_payload)).hexdigest(),
        "senderSignatureSha256": hashlib.sha256((handover.sender_signature or "").encode("ascii")).hexdigest(),
        "senderRegistryTarId": commitment_anchor["tar_id"],
        "senderRegistryTarVersion": commitment_anchor["tar_version"],
        "senderRegistryChecksum": commitment_anchor["registry_checksum"],
        "senderBlockchainChecksum": commitment_anchor["blockchain_checksum"],
        "capsuleRegistryTarId": capsule_anchor["tar_id"],
        "capsuleRegistryTarVersion": capsule_anchor["tar_version"],
        "capsuleRegistryChecksum": capsule_anchor["registry_checksum"],
        "capsuleBlockchainChecksum": capsule_anchor["blockchain_checksum"],
        "receiverKeyId": receiver_key.key_id,
        "outcome": decision,
        "verificationSummarySha256": summary_sha256,
        "issuedAt": format_timestamp(now),
        "expiresAt": format_timestamp(expires_at),
        "nonce": secrets.token_urlsafe(24),
    }
    canonical_json(payload)
    handover.receiver_key_id = receiver_key.key_id
    handover.receiver_verification_summary = summary
    handover.receiver_receipt_payload = payload
    handover.receiver_receipt_created_at = now
    record_incident_event(db, handover.incident_id, event_type="handover.verification_challenge_created",
                          actor_user_id=ctx.user.id, organization_id=ctx.org_id,
                          object_type="evidence_handover", object_id=handover.id,
                          payload={"handover_id": handover.id, "decision": decision,
                                   "verification_summary_sha256": summary_sha256,
                                   "failed_item_count": sum(item["file_integrity"] != "match"
                                                             for item in item_results)}, visibility="both")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                 event_type="handover.verification_challenge_created", object_type="evidence_handover",
                 object_id=handover.id, ip=ctx.ip,
                 payload={"decision": decision, "verification_summary_sha256": summary_sha256})
    db.commit()
    return {"handover_id": handover.id, "verification_summary": summary,
            "receipt_payload": payload, "expires_at": expires_at}


def sign_receiver_receipt(db: Session, ctx: AuthContext, handover_id: uuid.UUID,
                          signature: str, client: Optional[CompellioClient]) -> dict:
    handover = _receiver_handover(db, ctx, handover_id)
    if handover.receiver_signature == signature and handover.status in (
            "receipt_pending_registry", "accepted", "rejected", "verification_incomplete"):
        return handover_out(db, handover)
    if handover.status != "pending_acknowledgment" or handover.receiver_signature is not None:
        raise Conflict("This handover is not awaiting a receiver receipt.", code="handover_not_signable")
    payload = handover.receiver_receipt_payload
    summary = handover.receiver_verification_summary
    if not isinstance(payload, dict) or not isinstance(summary, dict) or handover.receiver_receipt_created_at is None:
        raise Conflict("Create a receiver verification challenge before signing the receipt.",
                       code="receiver_verification_missing")
    if utcnow() > handover.receiver_receipt_created_at + timedelta(minutes=15):
        raise Conflict("The receiver signing challenge expired; verify the package again.",
                       code="receiver_challenge_expired")
    key = db.scalar(select(OrganizationSigningKey).where(
        OrganizationSigningKey.key_id == handover.receiver_key_id,
        OrganizationSigningKey.organization_id == ctx.org_id,
        OrganizationSigningKey.status == "active",
        OrganizationSigningKey.proof_of_possession_verified_at.is_not(None)))
    if key is None:
        raise Conflict("The receiver signing key is unavailable or revoked.", code="receiver_key_unavailable")
    if not verify_signature(key.public_key, signature, payload):
        raise Unprocessable("The receiver signature does not match the exact canonical receipt.",
                            code="receiver_signature_invalid")
    if (payload.get("schema") != "trustmesh.handover-receipt.v1"
            or payload.get("purpose") != "trustmesh:handover-receipt:v1"
            or payload.get("handoverId") != str(handover.id)
            or payload.get("capsuleId") != str(handover.capsule_id)
            or payload.get("capsuleVersion") != handover.commitment_payload.get("capsuleVersion")
            or payload.get("senderOrganizationId") != str(handover.sender_organization_id)
            or payload.get("receiverOrganizationId") != str(handover.receiver_organization_id)
            or payload.get("receiverKeyId") != key.key_id
            or payload.get("verificationSummarySha256") != hashlib.sha256(canonical_json(summary)).hexdigest()
            or payload.get("outcome") != summary.get("decision")):
        raise Conflict("The receiver receipt no longer matches this handover verification.",
                       code="receiver_receipt_binding_invalid")
    if payload["outcome"] == "ACCEPTED" and any(
            item.get("file_integrity") != "match" or item.get("merkle_proof") != "match"
            for item in summary.get("items", [])):
        raise Conflict("A failed file check cannot be signed as an acceptance.",
                       code="receiver_verification_failed")
    if not _sender_signature_is_valid(db, handover):
        raise Conflict("The sender signature or its organization key binding did not verify.",
                       code="sender_signature_invalid")
    commitment_anchor, capsule_anchor = _live_sender_anchors(db, handover, client)
    if any(payload.get(field) != anchor.get(anchor_field) for field, anchor, anchor_field in (
            ("senderRegistryTarId", commitment_anchor, "tar_id"),
            ("senderRegistryTarVersion", commitment_anchor, "tar_version"),
            ("senderRegistryChecksum", commitment_anchor, "registry_checksum"),
            ("senderBlockchainChecksum", commitment_anchor, "blockchain_checksum"),
            ("capsuleRegistryTarId", capsule_anchor, "tar_id"),
            ("capsuleRegistryTarVersion", capsule_anchor, "tar_version"),
            ("capsuleRegistryChecksum", capsule_anchor, "registry_checksum"),
            ("capsuleBlockchainChecksum", capsule_anchor, "blockchain_checksum"))):
        raise Conflict("The Registry anchors changed after the receiver verification challenge.",
                       code="receiver_anchor_changed")

    receipt_id = uuid.UUID(payload["receiptId"])
    registry_payload = {
        "type": "trustmesh.handover-receipt", "schemaVersion": "1.0",
        "recordId": str(receipt_id), "handoverId": str(handover.id), "receipt": payload,
        "signature": {"algorithm": "Ed25519", "keyId": key.key_id,
                      "publicKey": key.public_key, "value": signature},
    }
    incident = db.get(Incident, handover.incident_id)
    record = registry_service.enqueue_handover_receipt(
        db, org_id=ctx.org_id, incident=incident, handover=handover,
        receipt_id=receipt_id, payload=registry_payload)
    handover.receiver_signature = signature
    handover.receiver_signed_at = utcnow()
    handover.status = "receipt_pending_registry"
    record_incident_event(db, handover.incident_id, event_type="handover.receiver_receipt_signed",
                          actor_user_id=ctx.user.id, organization_id=ctx.org_id,
                          object_type="evidence_handover", object_id=handover.id,
                          payload={"handover_id": handover.id, "receipt_id": receipt_id,
                                   "outcome": payload["outcome"], "receiver_key_id": key.key_id,
                                   "registry_record_id": record.id,
                                   "verification_summary_sha256": payload["verificationSummarySha256"]},
                          visibility="both")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id,
                 event_type="handover.receiver_receipt_signed", object_type="evidence_handover",
                 object_id=handover.id, ip=ctx.ip,
                 payload={"receipt_id": receipt_id, "outcome": payload["outcome"],
                          "registry_record_id": record.id})
    db.commit()
    db.refresh(handover)
    return handover_out(db, handover)
