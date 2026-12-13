"""SQLAlchemy models.

Ownership rule: every business row is reachable only through an organization
id, and every query in the service layer filters on it (see modules/*/service).
``evidence_events``, ``audit_logs``, ``acknowledgments`` and ``evidence_versions``
are append-only: triggers reject UPDATE/DELETE (PostgreSQL: migration 0001,
SQLite: installed on create_all) and the event tables are hash-chained.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import (JSON, BigInteger, Boolean, CheckConstraint, DDL, ForeignKey, Index, Integer, LargeBinary,
                        String, Text, UniqueConstraint, Uuid, event, func)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.clock import utcnow
from app.core.db import Base, UTCDateTime
from app.core.incident_state import IncidentStatus
from app.core.rbac import Role

JSONType = JSON().with_variant(JSONB(), "postgresql")

SEVERITIES = ("low", "medium", "high", "critical")
EVIDENCE_VISIBILITY = ("private", "shared")
ACK_ACTIONS = ("acknowledged", "rejected", "commented")
REGISTRY_STATUSES = ("pending", "submitting", "retry_scheduled", "submitted", "registered", "failed")
REGISTRY_SUBJECTS = ("evidence_version", "chain_checkpoint", "capsule_version",
                     "handover_commitment", "handover_receipt")
INVITATION_STATUSES = ("pending", "accepted", "declined", "revoked")
MEMBERSHIP_STATUSES = ("active", "removed")
ORG_STATUSES = ("active", "suspended")
EMAIL_STATUSES = ("not_requested", "pending", "sent", "failed")


def _in(column: str, values) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


ROLE_VALUES = [r.value for r in Role]
STATUS_VALUES = [s.value for s in IncidentStatus]


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid, primary_key=True, default=uuid.uuid4)


def _created() -> Mapped[datetime]:
    return mapped_column(UTCDateTime, nullable=False, default=utcnow)


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(63), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    created_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = _created()
    __table_args__ = (
        UniqueConstraint("slug", name="uq_organizations_slug"),
        CheckConstraint(_in("status", ORG_STATUSES), name="ck_organizations_status"),
    )


Index("uq_organizations_name_lower", func.lower(Organization.name), unique=True)


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _uuid_pk()
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    email_verified_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    password_changed_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
    created_at: Mapped[datetime] = _created()
    __table_args__ = (UniqueConstraint("email", name="uq_users_email"),)


class Membership(Base):
    __tablename__ = "memberships"
    id: Mapped[uuid.UUID] = _uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    invited_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = _created()
    user: Mapped["User"] = relationship("User", foreign_keys="Membership.user_id")
    organization: Mapped["Organization"] = relationship("Organization")
    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="uq_memberships_org_user"),
        Index("ix_memberships_user_status", "user_id", "status"),
        CheckConstraint(_in("role", ROLE_VALUES), name="ck_memberships_role"),
        CheckConstraint(_in("status", MEMBERSHIP_STATUSES), name="ck_memberships_status"),
    )


class Invitation(Base):
    __tablename__ = "invitations"
    id: Mapped[uuid.UUID] = _uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    invited_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    responded_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    accepted_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_invitations_token_hash"),
        Index("ix_invitations_org_status", "organization_id", "status"),
        CheckConstraint(_in("role", ROLE_VALUES), name="ck_invitations_role"),
        CheckConstraint(_in("status", INVITATION_STATUSES), name="ck_invitations_status"),
    )


class UserSession(Base):
    __tablename__ = "sessions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    active_organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=True)
    created_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_sessions_token_hash"),
        Index("ix_sessions_user", "user_id"),
    )


class PasswordReset(Base):
    __tablename__ = "password_resets"
    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_password_resets_token_hash"),
        Index("ix_password_resets_user", "user_id"),
    )


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[uuid.UUID] = _uuid_pk()
    reference: Mapped[str] = mapped_column(String(24), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="draft")
    reporting_organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    notified_organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=True)
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
    reported_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    notified_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    closed_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    __table_args__ = (
        UniqueConstraint("reference", name="uq_incidents_reference"),
        Index("ix_incidents_reporter_status", "reporting_organization_id", "status"),
        Index("ix_incidents_notified_status", "notified_organization_id", "status"),
        CheckConstraint(_in("status", STATUS_VALUES), name="ck_incidents_status"),
        CheckConstraint(_in("severity", SEVERITIES), name="ck_incidents_severity"),
        CheckConstraint("notified_organization_id IS NULL OR notified_organization_id <> reporting_organization_id",
                        name="ck_incidents_distinct_orgs"),
    )


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[uuid.UUID] = _uuid_pk()
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("incidents.id"), nullable=False)
    owner_organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    visibility: Mapped[str] = mapped_column(String(16), nullable=False, default="private")
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    __table_args__ = (
        Index("ix_evidence_incident", "incident_id"),
        Index("ix_evidence_owner", "owner_organization_id"),
        CheckConstraint(_in("visibility", EVIDENCE_VISIBILITY), name="ck_evidence_visibility"),
    )


class EvidenceVersion(Base):
    __tablename__ = "evidence_versions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    evidence_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("evidence.id"), nullable=False)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(32), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    detected_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(128), nullable=False)
    uploaded_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    __table_args__ = (
        UniqueConstraint("evidence_id", "version_number", name="uq_evidence_versions_number"),
        UniqueConstraint("storage_key", name="uq_evidence_versions_storage_key"),
        Index("ix_evidence_versions_sha256", "sha256"),
    )


class EvidenceCapsule(Base):
    """Organization-owned working collection; sealed snapshots live in EvidenceCapsuleVersion."""
    __tablename__ = "evidence_capsules"
    id: Mapped[uuid.UUID] = _uuid_pk()
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("incidents.id"), nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="draft")
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
    __table_args__ = (
        Index("ix_evidence_capsules_incident_org", "incident_id", "organization_id"),
        CheckConstraint(_in("status", ("draft", "sealed")), name="ck_evidence_capsules_status"),
    )


class EvidenceCapsuleDraftItem(Base):
    """Mutable membership for the current draft only. Sealing snapshots it into an immutable version."""
    __tablename__ = "evidence_capsule_draft_items"
    id: Mapped[uuid.UUID] = _uuid_pk()
    capsule_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("evidence_capsules.id"), nullable=False)
    evidence_version_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("evidence_versions.id"), nullable=False)
    added_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    __table_args__ = (
        UniqueConstraint("capsule_id", "evidence_version_id", name="uq_capsule_draft_item_version"),
        Index("ix_capsule_draft_items_capsule", "capsule_id"),
    )


class EvidenceCapsuleVersion(Base):
    """Immutable sealed manifest and commitment; later edits always create a newer row."""
    __tablename__ = "evidence_capsule_versions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    capsule_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("evidence_capsules.id"), nullable=False)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    merkle_algorithm: Mapped[str] = mapped_column(String(48), nullable=False)
    merkle_root: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest_json: Mapped[Any] = mapped_column(JSONType, nullable=False)
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False)
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    sealed_at: Mapped[datetime] = _created()
    __table_args__ = (
        UniqueConstraint("capsule_id", "version_number", name="uq_evidence_capsule_version_number"),
        Index("ix_evidence_capsule_versions_capsule", "capsule_id"),
        CheckConstraint("version_number >= 1", name="ck_evidence_capsule_version_positive"),
        CheckConstraint("evidence_count >= 1", name="ck_evidence_capsule_version_nonempty"),
        CheckConstraint(_in("merkle_algorithm", ("trustmesh-merkle-sha256-v1",)),
                        name="ck_evidence_capsule_merkle_algorithm"),
    )


class OrganizationSigningKey(Base):
    """Public Ed25519 key explicitly registered to an organization; private keys never enter TrustMesh."""
    __tablename__ = "organization_signing_keys"
    id: Mapped[uuid.UUID] = _uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    key_id: Mapped[str] = mapped_column(String(96), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(16), nullable=False, default="Ed25519")
    public_key: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    registered_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    proof_of_possession_verified_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    __table_args__ = (
        UniqueConstraint("key_id", name="uq_organization_signing_key_id"),
        Index("ix_org_signing_keys_org_status", "organization_id", "status"),
        CheckConstraint("algorithm = 'Ed25519'", name="ck_org_signing_key_algorithm"),
        CheckConstraint(_in("status", ("active", "revoked")), name="ck_org_signing_key_status"),
    )


class OrganizationSigningKeyChallenge(Base):
    """Short-lived, single-use proof-of-possession challenge for a public signing key."""
    __tablename__ = "organization_signing_key_challenges"
    id: Mapped[uuid.UUID] = _uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    key_id: Mapped[str] = mapped_column(String(96), nullable=False)
    public_key: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    challenge_payload: Mapped[dict] = mapped_column(JSONType, nullable=False)
    requested_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    __table_args__ = (
        Index("ix_signing_key_challenges_org_expiry", "organization_id", "expires_at"),
        CheckConstraint("expires_at > created_at", name="ck_signing_key_challenge_expiry"),
    )


class EvidenceHandover(Base):
    """A signed commitment to transfer one immutable Capsule version to one organization."""
    __tablename__ = "evidence_handovers"
    id: Mapped[uuid.UUID] = _uuid_pk()
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("incidents.id"), nullable=False)
    capsule_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("evidence_capsules.id"), nullable=False)
    capsule_version_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("evidence_capsule_versions.id"), nullable=False)
    sender_organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    receiver_organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    sender_key_id: Mapped[str] = mapped_column(String(96), ForeignKey("organization_signing_keys.key_id"), nullable=False)
    receiver_key_id: Mapped[Optional[str]] = mapped_column(String(96), ForeignKey("organization_signing_keys.key_id"), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="draft")
    commitment_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    commitment_payload: Mapped[Any] = mapped_column(JSONType, nullable=False)
    sender_signature: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    receiver_verification_summary: Mapped[Optional[Any]] = mapped_column(JSONType, nullable=True)
    receiver_receipt_payload: Mapped[Optional[Any]] = mapped_column(JSONType, nullable=True)
    receiver_signature: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    signed_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    receiver_receipt_created_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    receiver_signed_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    __table_args__ = (
        UniqueConstraint("commitment_nonce", name="uq_evidence_handover_nonce"),
        UniqueConstraint("sender_organization_id", "idempotency_key", name="uq_handover_sender_idempotency"),
        Index("ix_handovers_sender_status", "sender_organization_id", "status"),
        Index("ix_handovers_receiver_status", "receiver_organization_id", "status"),
        Index("ix_handovers_capsule_version", "capsule_version_id"),
        CheckConstraint("sender_organization_id <> receiver_organization_id", name="ck_handover_distinct_orgs"),
        CheckConstraint(_in("status", ("draft", "pending_registry", "pending_acknowledgment",
                                         "receipt_pending_registry", "accepted", "rejected",
                                         "verification_incomplete", "revoked")),
                        name="ck_evidence_handover_status"),
    )


class _ChainedMixin:
    """Columns shared by the two hash-chained, append-only event tables."""
    chain_key: Mapped[str] = mapped_column(String(80), nullable=False)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    object_type: Mapped[str] = mapped_column(String(32), nullable=False)
    object_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    payload: Mapped[Any] = mapped_column(JSONType, nullable=False, default=dict)
    created_at: Mapped[datetime] = _created()
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class EvidenceEvent(_ChainedMixin, Base):
    """Incident timeline. One hash chain per incident (chain_key = 'incident:<id>')."""
    __tablename__ = "evidence_events"
    id: Mapped[uuid.UUID] = _uuid_pk()
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("incidents.id"), nullable=False)
    actor_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=True)
    __table_args__ = (
        UniqueConstraint("chain_key", "seq", name="uq_evidence_events_chain_seq"),
        UniqueConstraint("event_hash", name="uq_evidence_events_hash"),
        Index("ix_evidence_events_incident_seq", "incident_id", "seq"),
    )


class AuditLog(_ChainedMixin, Base):
    """Security/administrative log. One hash chain per organization ('org:<id>') plus 'system'."""
    __tablename__ = "audit_logs"
    id: Mapped[uuid.UUID] = _uuid_pk()
    actor_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=True)
    # Some auditable object identifiers are namespaced cryptographic key IDs,
    # longer than the 64-character content-hash limit used by EvidenceEvent.
    object_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    __table_args__ = (
        UniqueConstraint("chain_key", "seq", name="uq_audit_logs_chain_seq"),
        UniqueConstraint("event_hash", name="uq_audit_logs_hash"),
        Index("ix_audit_logs_org_seq", "organization_id", "seq"),
    )


class Acknowledgment(Base):
    """Receipt/rejection/comment by the notified organization. Immutable. Receipt only:
    it never attests to the authenticity of the content."""
    __tablename__ = "acknowledgments"
    id: Mapped[uuid.UUID] = _uuid_pk()
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("incidents.id"), nullable=False)
    evidence_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("evidence.id"), nullable=True)
    evidence_version_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("evidence_versions.id"), nullable=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    referenced_event_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    event_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("evidence_events.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    __table_args__ = (
        Index("ix_acknowledgments_incident", "incident_id"),
        Index("ix_acknowledgments_org", "organization_id"),
        CheckConstraint(_in("action", ACK_ACTIONS), name="ck_acknowledgments_action"),
    )


class RegistryRecord(Base):
    """Outbox row for one registration in the external registry (Compellio)."""
    __tablename__ = "registry_records"
    id: Mapped[uuid.UUID] = _uuid_pk()  # also embedded in the payload as 'recordId'
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    incident_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("incidents.id"), nullable=True)
    subject_type: Mapped[str] = mapped_column(String(24), nullable=False)
    subject_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    payload: Mapped[Any] = mapped_column(JSONType, nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ambiguous_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
    last_attempt_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    last_error_code: Mapped[Optional[str]] = mapped_column(String(48), nullable=True)
    last_error_message: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    external_id: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    external_receipt: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    external_checksum: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    external_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    registry_endpoint: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    response: Mapped[Optional[Any]] = mapped_column(JSONType, nullable=True)
    registered_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    readback_verified_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
    __table_args__ = (
        UniqueConstraint("subject_type", "subject_id", name="uq_registry_records_subject"),
        Index("ix_registry_records_due", "status", "next_attempt_at"),
        Index("ix_registry_records_incident", "incident_id"),
        Index("ix_registry_records_external", "external_id"),
        CheckConstraint(_in("status", REGISTRY_STATUSES), name="ck_registry_records_status"),
        CheckConstraint(_in("subject_type", REGISTRY_SUBJECTS), name="ck_registry_records_subject"),
    )


class TelemetrySensor(Base):
    """Organization-owned Suricata EVE credential. The plaintext is never stored."""
    __tablename__ = "telemetry_sensors"
    id: Mapped[uuid.UUID] = _uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, default="suricata_eve")
    ingestion_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    credential_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    credential_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    last_event_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    event_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    revoked_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    __table_args__ = (
        UniqueConstraint("organization_id", "display_name", name="uq_telemetry_sensors_org_name"),
        Index("ix_telemetry_sensors_org_status", "organization_id", "status"),
        CheckConstraint("source_type = 'suricata_eve'", name="ck_telemetry_sensor_source"),
        CheckConstraint(_in("ingestion_mode", ("LIVE", "REPLAY", "FILE_INGEST", "SYNTHETIC")),
                        name="ck_telemetry_sensor_mode"),
        CheckConstraint(_in("status", ("active", "revoked")), name="ck_telemetry_sensor_status"),
        CheckConstraint("credential_version >= 1", name="ck_telemetry_sensor_credential_version"),
        CheckConstraint("event_count >= 0", name="ck_telemetry_sensor_event_count"),
        CheckConstraint("(status = 'active' AND revoked_at IS NULL) OR (status = 'revoked' AND revoked_at IS NOT NULL)",
                        name="ck_telemetry_sensor_revocation"),
    )


class TelemetryEvent(Base):
    """Append-only original Suricata EVE record and indexed normalized fields."""
    __tablename__ = "telemetry_events"
    id: Mapped[uuid.UUID] = _uuid_pk()
    sensor_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("telemetry_sensors.id"), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    ingested_at: Mapped[datetime] = _created()
    source_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_record: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    src_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dest_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    dest_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    flow_id: Mapped[Optional[str]] = mapped_column(String(24), nullable=True)
    signature: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    signature_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    category: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    engine_severity: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    source_ref: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    __table_args__ = (
        UniqueConstraint("sensor_id", "source_digest", name="uq_telemetry_event_sensor_digest"),
        Index("ix_telemetry_event_sensor_observed", "sensor_id", "observed_at"),
        Index("ix_telemetry_event_type_observed", "event_type", "observed_at"),
        Index("ix_telemetry_event_src_ip", "src_ip"),
        Index("ix_telemetry_event_dest_ip", "dest_ip"),
        Index("ix_telemetry_event_signature_id", "signature_id"),
        CheckConstraint("length(source_digest) = 64", name="ck_telemetry_event_digest_length"),
        CheckConstraint("length(raw_record) BETWEEN 1 AND 65536", name="ck_telemetry_event_raw_size"),
        CheckConstraint("src_port IS NULL OR src_port BETWEEN 0 AND 65535", name="ck_telemetry_event_src_port"),
        CheckConstraint("dest_port IS NULL OR dest_port BETWEEN 0 AND 65535", name="ck_telemetry_event_dest_port"),
        CheckConstraint("signature_id IS NULL OR signature_id >= 0", name="ck_telemetry_event_signature_id"),
        CheckConstraint("engine_severity IS NULL OR engine_severity BETWEEN 1 AND 255",
                        name="ck_telemetry_event_engine_severity"),
    )


class TelemetryEventIncidentLink(Base):
    """Append-only association between a network observation and an existing case."""
    __tablename__ = "telemetry_event_incidents"
    id: Mapped[uuid.UUID] = _uuid_pk()
    event_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("telemetry_events.id"), nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("incidents.id"), nullable=False)
    linked_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    __table_args__ = (
        UniqueConstraint("event_id", "incident_id", name="uq_telemetry_event_incident"),
        Index("ix_telemetry_event_incidents_org", "organization_id", "created_at"),
        Index("ix_telemetry_event_incidents_incident", "incident_id"),
    )


class TelemetryEventEvidenceLink(Base):
    """Append-only link to the existing immutable evidence version produced by preservation."""
    __tablename__ = "telemetry_event_evidence"
    id: Mapped[uuid.UUID] = _uuid_pk()
    event_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("telemetry_events.id"), nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    evidence_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("evidence.id"), nullable=False)
    evidence_version_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("evidence_versions.id"), nullable=False)
    linked_by_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    __table_args__ = (
        UniqueConstraint("event_id", "evidence_version_id", name="uq_telemetry_event_evidence_version"),
        Index("ix_telemetry_event_evidence_org", "organization_id", "created_at"),
        Index("ix_telemetry_event_evidence_evidence", "evidence_id"),
    )


class NotificationEvent(Base):
    __tablename__ = "notification_events"
    id: Mapped[uuid.UUID] = _uuid_pk()
    recipient_user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(48), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False, default="")
    object_type: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    object_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = _created()
    read_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    email_status: Mapped[str] = mapped_column(String(16), nullable=False, default="not_requested")
    email_error: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    __table_args__ = (
        Index("ix_notifications_recipient", "recipient_user_id", "read_at"),
        CheckConstraint(_in("email_status", EMAIL_STATUSES), name="ck_notifications_email_status"),
    )


# --- append-only enforcement for SQLite (dev/tests). PostgreSQL gets its triggers in migration 0001.
APPEND_ONLY_TABLES = ("evidence_events", "audit_logs", "acknowledgments", "evidence_versions",
                      "evidence_capsule_versions", "telemetry_events", "telemetry_event_incidents",
                      "telemetry_event_evidence")
for _t in APPEND_ONLY_TABLES:
    _table = Base.metadata.tables[_t]
    for _op in ("update", "delete"):
        event.listen(
            _table, "after_create",
            DDL(f"CREATE TRIGGER IF NOT EXISTS {_t}_no_{_op} BEFORE {_op.upper()} ON {_t} "
                f"BEGIN SELECT RAISE(ABORT, 'append-only table'); END").execute_if(dialect="sqlite"),
        )

# Sensor identity is immutable in SQLite; only credential rotation/revocation and
# server-observed health counters may change.
event.listen(TelemetrySensor.__table__, "after_create", DDL(
    "CREATE TRIGGER IF NOT EXISTS telemetry_sensors_protected BEFORE UPDATE ON telemetry_sensors "
    "WHEN OLD.id != NEW.id OR OLD.organization_id != NEW.organization_id OR "
    "OLD.display_name != NEW.display_name OR OLD.source_type != NEW.source_type OR "
    "OLD.ingestion_mode != NEW.ingestion_mode OR OLD.created_by_user_id != NEW.created_by_user_id OR "
    "OLD.created_at != NEW.created_at OR NEW.event_count < OLD.event_count OR "
    "(OLD.status = 'revoked' AND (OLD.status != NEW.status OR OLD.credential_hash != NEW.credential_hash OR "
    "OLD.credential_version != NEW.credential_version OR OLD.revoked_at IS NOT NEW.revoked_at)) OR "
    "(OLD.credential_hash != NEW.credential_hash AND NOT "
    "(OLD.status = 'active' AND NEW.status IN ('active','revoked') AND "
    "NEW.credential_version = OLD.credential_version + 1)) OR "
    "(OLD.credential_version != NEW.credential_version AND OLD.credential_hash = NEW.credential_hash) OR "
    "(OLD.status != NEW.status AND NOT (OLD.status = 'active' AND NEW.status = 'revoked' "
    "AND NEW.revoked_at IS NOT NULL)) OR (NEW.status = 'active' AND NEW.revoked_by_user_id IS NOT NULL) "
    "BEGIN SELECT RAISE(ABORT, 'sensor identity is immutable; rotate or revoke through the authorized API'); END"
).execute_if(dialect="sqlite"))
event.listen(TelemetrySensor.__table__, "after_create", DDL(
    "CREATE TRIGGER IF NOT EXISTS telemetry_sensors_no_delete BEFORE DELETE ON telemetry_sensors "
    "BEGIN SELECT RAISE(ABORT, 'sensor registrations are immutable'); END"
).execute_if(dialect="sqlite"))

# Organization key material and handover commitments are immutable in SQLite too.
event.listen(OrganizationSigningKey.__table__, "after_create", DDL(
    "CREATE TRIGGER IF NOT EXISTS organization_signing_keys_immutable BEFORE UPDATE ON organization_signing_keys "
    "WHEN OLD.id != NEW.id OR OLD.organization_id != NEW.organization_id OR OLD.key_id != NEW.key_id "
    "OR OLD.algorithm != NEW.algorithm OR OLD.public_key != NEW.public_key OR OLD.display_name != NEW.display_name "
    "OR OLD.registered_by_user_id != NEW.registered_by_user_id OR OLD.created_at != NEW.created_at "
    "OR (OLD.proof_of_possession_verified_at IS NOT NULL AND OLD.proof_of_possession_verified_at IS NOT NEW.proof_of_possession_verified_at) "
    "OR (OLD.status = 'revoked' AND OLD.status != NEW.status) "
    "OR (OLD.status = 'revoked' AND OLD.revoked_at IS NOT NEW.revoked_at) "
    "OR (OLD.status = 'revoked' AND OLD.proof_of_possession_verified_at IS NOT NEW.proof_of_possession_verified_at) "
    "OR (NEW.status = 'active' AND NEW.revoked_at IS NOT NULL) "
    "OR (OLD.status != NEW.status AND NOT (OLD.status = 'active' AND NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL)) "
    "BEGIN SELECT RAISE(ABORT, 'registered signing key material is immutable'); END"
).execute_if(dialect="sqlite"))
event.listen(OrganizationSigningKey.__table__, "after_create", DDL(
    "CREATE TRIGGER IF NOT EXISTS organization_signing_keys_no_delete BEFORE DELETE ON organization_signing_keys "
    "BEGIN SELECT RAISE(ABORT, 'registered signing keys are immutable'); END"
).execute_if(dialect="sqlite"))
event.listen(EvidenceHandover.__table__, "after_create", DDL(
    "CREATE TRIGGER IF NOT EXISTS evidence_handovers_commitment_immutable BEFORE UPDATE ON evidence_handovers "
    "WHEN OLD.id != NEW.id OR OLD.incident_id != NEW.incident_id OR OLD.capsule_id != NEW.capsule_id "
    "OR OLD.capsule_version_id != NEW.capsule_version_id OR OLD.sender_organization_id != NEW.sender_organization_id "
    "OR OLD.receiver_organization_id != NEW.receiver_organization_id OR OLD.sender_key_id != NEW.sender_key_id "
    "OR OLD.commitment_nonce != NEW.commitment_nonce OR OLD.idempotency_key != NEW.idempotency_key "
    "OR OLD.commitment_payload != NEW.commitment_payload OR OLD.created_by_user_id != NEW.created_by_user_id "
    "OR OLD.created_at != NEW.created_at "
    "OR (OLD.sender_signature IS NOT NULL AND OLD.sender_signature != NEW.sender_signature) "
    "OR (OLD.signed_at IS NOT NULL AND OLD.signed_at != NEW.signed_at) "
    "OR (OLD.receiver_signature IS NOT NULL AND (OLD.receiver_key_id != NEW.receiver_key_id "
    "OR OLD.receiver_verification_summary != NEW.receiver_verification_summary "
    "OR OLD.receiver_receipt_payload != NEW.receiver_receipt_payload "
    "OR OLD.receiver_signature != NEW.receiver_signature "
    "OR OLD.receiver_receipt_created_at != NEW.receiver_receipt_created_at "
    "OR OLD.receiver_signed_at != NEW.receiver_signed_at)) "
    "OR (OLD.status != NEW.status AND NOT ((OLD.status = 'draft' AND NEW.status = 'pending_registry') "
    "OR (OLD.status = 'pending_registry' AND NEW.status IN ('pending_acknowledgment', 'verification_incomplete', 'revoked')) "
    "OR (OLD.status = 'pending_acknowledgment' AND NEW.status IN ('receipt_pending_registry', 'verification_incomplete', 'revoked')) "
    "OR (OLD.status = 'receipt_pending_registry' AND NEW.status IN ('accepted', 'rejected', 'verification_incomplete', 'revoked')))) "
    "BEGIN SELECT RAISE(ABORT, 'handover commitment is immutable'); END"
).execute_if(dialect="sqlite"))
event.listen(EvidenceHandover.__table__, "after_create", DDL(
    "CREATE TRIGGER IF NOT EXISTS evidence_handovers_no_delete BEFORE DELETE ON evidence_handovers "
    "BEGIN SELECT RAISE(ABORT, 'handover records are immutable'); END"
).execute_if(dialect="sqlite"))
