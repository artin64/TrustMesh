"""Receiver verification summaries and signed handover receipts.

Revision ID: 0004
Revises: 0003
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

JSON_T = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    with op.batch_alter_table("evidence_handovers") as batch:
        batch.add_column(sa.Column("receiver_key_id", sa.String(96), nullable=True))
        batch.add_column(sa.Column("receiver_verification_summary", JSON_T, nullable=True))
        batch.add_column(sa.Column("receiver_receipt_payload", JSON_T, nullable=True))
        batch.add_column(sa.Column("receiver_signature", sa.String(128), nullable=True))
        batch.add_column(sa.Column("receiver_receipt_created_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("receiver_signed_at", sa.DateTime(timezone=True), nullable=True))
        batch.create_foreign_key("fk_evidence_handovers_receiver_key_id", "organization_signing_keys",
                                 ["receiver_key_id"], ["key_id"])
        batch.drop_constraint("ck_evidence_handover_status", type_="check")
        batch.create_check_constraint(
            "ck_evidence_handover_status",
            "status IN ('draft', 'pending_registry', 'pending_acknowledgment', 'receipt_pending_registry', "
            "'accepted', 'rejected', 'verification_incomplete', 'revoked')",
        )
    with op.batch_alter_table("registry_records") as batch:
        batch.drop_constraint("ck_registry_records_subject", type_="check")
        batch.create_check_constraint(
            "ck_registry_records_subject",
            "subject_type IN ('evidence_version', 'chain_checkpoint', 'capsule_version', "
            "'handover_commitment', 'handover_receipt')",
        )

    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
        CREATE OR REPLACE FUNCTION trustmesh_protect_handover_commitment() RETURNS trigger AS $$
        BEGIN
          IF TG_OP = 'DELETE' OR
             NEW.id IS DISTINCT FROM OLD.id OR
             NEW.incident_id IS DISTINCT FROM OLD.incident_id OR
             NEW.capsule_id IS DISTINCT FROM OLD.capsule_id OR
             NEW.capsule_version_id IS DISTINCT FROM OLD.capsule_version_id OR
             NEW.sender_organization_id IS DISTINCT FROM OLD.sender_organization_id OR
             NEW.receiver_organization_id IS DISTINCT FROM OLD.receiver_organization_id OR
             NEW.sender_key_id IS DISTINCT FROM OLD.sender_key_id OR
             NEW.commitment_nonce IS DISTINCT FROM OLD.commitment_nonce OR
             NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
             NEW.commitment_payload IS DISTINCT FROM OLD.commitment_payload OR
             NEW.created_by_user_id IS DISTINCT FROM OLD.created_by_user_id OR
             NEW.created_at IS DISTINCT FROM OLD.created_at OR
             (OLD.sender_signature IS NOT NULL AND NEW.sender_signature IS DISTINCT FROM OLD.sender_signature) OR
             (OLD.signed_at IS NOT NULL AND NEW.signed_at IS DISTINCT FROM OLD.signed_at) OR
             (OLD.receiver_signature IS NOT NULL AND
               (NEW.receiver_key_id IS DISTINCT FROM OLD.receiver_key_id OR
                NEW.receiver_verification_summary IS DISTINCT FROM OLD.receiver_verification_summary OR
                NEW.receiver_receipt_payload IS DISTINCT FROM OLD.receiver_receipt_payload OR
                NEW.receiver_signature IS DISTINCT FROM OLD.receiver_signature OR
                NEW.receiver_receipt_created_at IS DISTINCT FROM OLD.receiver_receipt_created_at OR
                NEW.receiver_signed_at IS DISTINCT FROM OLD.receiver_signed_at)) OR
             (OLD.receiver_signed_at IS NOT NULL AND NEW.receiver_signed_at IS DISTINCT FROM OLD.receiver_signed_at) OR
             (OLD.status IS DISTINCT FROM NEW.status AND NOT
               ((OLD.status = 'draft' AND NEW.status = 'pending_registry') OR
                (OLD.status = 'pending_registry' AND NEW.status IN ('pending_acknowledgment', 'verification_incomplete', 'revoked')) OR
                (OLD.status = 'pending_acknowledgment' AND NEW.status IN ('receipt_pending_registry', 'verification_incomplete', 'revoked')) OR
                (OLD.status = 'receipt_pending_registry' AND NEW.status IN ('accepted', 'rejected', 'verification_incomplete', 'revoked')))) THEN
            RAISE EXCEPTION 'handover commitment and signed receipt are immutable';
          END IF;
          RETURN NEW;
        END; $$ LANGUAGE plpgsql;
        """)
    elif op.get_bind().dialect.name == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS evidence_handovers_commitment_immutable")
        op.execute("""
        CREATE TRIGGER evidence_handovers_commitment_immutable BEFORE UPDATE ON evidence_handovers
        WHEN OLD.id != NEW.id OR OLD.incident_id != NEW.incident_id OR OLD.capsule_id != NEW.capsule_id
          OR OLD.capsule_version_id != NEW.capsule_version_id
          OR OLD.sender_organization_id != NEW.sender_organization_id
          OR OLD.receiver_organization_id != NEW.receiver_organization_id
          OR OLD.sender_key_id != NEW.sender_key_id OR OLD.commitment_nonce != NEW.commitment_nonce
          OR OLD.idempotency_key != NEW.idempotency_key OR OLD.commitment_payload != NEW.commitment_payload
          OR OLD.created_by_user_id != NEW.created_by_user_id OR OLD.created_at != NEW.created_at
          OR (OLD.sender_signature IS NOT NULL AND OLD.sender_signature != NEW.sender_signature)
          OR (OLD.signed_at IS NOT NULL AND OLD.signed_at != NEW.signed_at)
          OR (OLD.receiver_signature IS NOT NULL AND
            (OLD.receiver_key_id != NEW.receiver_key_id
             OR OLD.receiver_verification_summary != NEW.receiver_verification_summary
             OR OLD.receiver_receipt_payload != NEW.receiver_receipt_payload
             OR OLD.receiver_signature != NEW.receiver_signature
             OR OLD.receiver_receipt_created_at != NEW.receiver_receipt_created_at
             OR OLD.receiver_signed_at != NEW.receiver_signed_at))
          OR (OLD.receiver_signed_at IS NOT NULL AND OLD.receiver_signed_at != NEW.receiver_signed_at)
          OR (OLD.status != NEW.status AND NOT
            ((OLD.status = 'draft' AND NEW.status = 'pending_registry')
             OR (OLD.status = 'pending_registry' AND NEW.status IN ('pending_acknowledgment', 'verification_incomplete', 'revoked'))
             OR (OLD.status = 'pending_acknowledgment' AND NEW.status IN ('receipt_pending_registry', 'verification_incomplete', 'revoked'))
             OR (OLD.status = 'receipt_pending_registry' AND NEW.status IN ('accepted', 'rejected', 'verification_incomplete', 'revoked'))))
        BEGIN SELECT RAISE(ABORT, 'handover commitment and signed receipt are immutable'); END;
        """)


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS evidence_handovers_commitment_immutable")
    elif dialect == "postgresql":
        op.execute("""
        CREATE OR REPLACE FUNCTION trustmesh_protect_handover_commitment() RETURNS trigger AS $$
        BEGIN
          IF TG_OP = 'DELETE' OR
             NEW.id IS DISTINCT FROM OLD.id OR
             NEW.incident_id IS DISTINCT FROM OLD.incident_id OR
             NEW.capsule_id IS DISTINCT FROM OLD.capsule_id OR
             NEW.capsule_version_id IS DISTINCT FROM OLD.capsule_version_id OR
             NEW.sender_organization_id IS DISTINCT FROM OLD.sender_organization_id OR
             NEW.receiver_organization_id IS DISTINCT FROM OLD.receiver_organization_id OR
             NEW.sender_key_id IS DISTINCT FROM OLD.sender_key_id OR
             NEW.commitment_nonce IS DISTINCT FROM OLD.commitment_nonce OR
             NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
             NEW.commitment_payload IS DISTINCT FROM OLD.commitment_payload OR
             NEW.created_by_user_id IS DISTINCT FROM OLD.created_by_user_id OR
             NEW.created_at IS DISTINCT FROM OLD.created_at OR
             (OLD.sender_signature IS NOT NULL AND NEW.sender_signature IS DISTINCT FROM OLD.sender_signature) OR
             (OLD.signed_at IS NOT NULL AND NEW.signed_at IS DISTINCT FROM OLD.signed_at) OR
             (OLD.status IS DISTINCT FROM NEW.status AND NOT
               ((OLD.status = 'draft' AND NEW.status = 'pending_registry') OR
                (OLD.status = 'pending_registry' AND NEW.status IN ('pending_acknowledgment', 'verification_incomplete', 'revoked')) OR
                (OLD.status = 'pending_acknowledgment' AND NEW.status IN ('accepted', 'rejected', 'verification_incomplete', 'revoked')))) THEN
            RAISE EXCEPTION 'handover commitment is immutable';
          END IF;
          RETURN NEW;
        END; $$ LANGUAGE plpgsql;
        """)
    with op.batch_alter_table("registry_records") as batch:
        batch.drop_constraint("ck_registry_records_subject", type_="check")
        batch.create_check_constraint(
            "ck_registry_records_subject",
            "subject_type IN ('evidence_version', 'chain_checkpoint', 'capsule_version', 'handover_commitment')",
        )
    with op.batch_alter_table("evidence_handovers") as batch:
        batch.drop_constraint("ck_evidence_handover_status", type_="check")
        batch.create_check_constraint(
            "ck_evidence_handover_status",
            "status IN ('draft', 'pending_registry', 'pending_acknowledgment', 'accepted', "
            "'rejected', 'verification_incomplete', 'revoked')",
        )
        batch.drop_column("receiver_signed_at")
        batch.drop_column("receiver_receipt_created_at")
        batch.drop_column("receiver_signature")
        batch.drop_column("receiver_receipt_payload")
        batch.drop_column("receiver_verification_summary")
        batch.drop_column("receiver_key_id")
    if dialect == "sqlite":
        op.execute("""
        CREATE TRIGGER evidence_handovers_commitment_immutable BEFORE UPDATE ON evidence_handovers
        WHEN OLD.id != NEW.id OR OLD.incident_id != NEW.incident_id OR OLD.capsule_id != NEW.capsule_id
          OR OLD.sender_organization_id != NEW.sender_organization_id OR OLD.sender_key_id != NEW.sender_key_id
          OR OLD.commitment_nonce != NEW.commitment_nonce OR OLD.idempotency_key != NEW.idempotency_key
          OR OLD.commitment_payload != NEW.commitment_payload OR OLD.created_by_user_id != NEW.created_by_user_id
          OR OLD.created_at != NEW.created_at
          OR (OLD.sender_signature IS NOT NULL AND OLD.sender_signature != NEW.sender_signature)
          OR (OLD.signed_at IS NOT NULL AND OLD.signed_at != NEW.signed_at)
          OR (OLD.status != NEW.status AND NOT
            ((OLD.status = 'draft' AND NEW.status = 'pending_registry')
             OR (OLD.status = 'pending_registry' AND NEW.status IN ('pending_acknowledgment', 'verification_incomplete', 'revoked'))
             OR (OLD.status = 'pending_acknowledgment' AND NEW.status IN ('accepted', 'rejected', 'verification_incomplete', 'revoked'))))
        BEGIN SELECT RAISE(ABORT, 'handover commitment is immutable'); END;
        """)
