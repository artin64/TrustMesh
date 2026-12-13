"""Organization public signing keys and signed Capsule handovers.

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

JSON_T = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "organization_signing_keys",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("key_id", sa.String(96), nullable=False),
        sa.Column("algorithm", sa.String(16), nullable=False),
        sa.Column("public_key", sa.String(64), nullable=False),
        sa.Column("display_name", sa.String(80), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("registered_by_user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("key_id", name="uq_organization_signing_key_id"),
        sa.CheckConstraint("algorithm = 'Ed25519'", name="ck_org_signing_key_algorithm"),
        sa.CheckConstraint("status IN ('active', 'revoked')", name="ck_org_signing_key_status"),
    )
    op.create_index("ix_org_signing_keys_org_status", "organization_signing_keys", ["organization_id", "status"])

    op.create_table(
        "evidence_handovers",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id"), nullable=False),
        sa.Column("capsule_id", sa.Uuid(), sa.ForeignKey("evidence_capsules.id"), nullable=False),
        sa.Column("capsule_version_id", sa.Uuid(), sa.ForeignKey("evidence_capsule_versions.id"), nullable=False),
        sa.Column("sender_organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("receiver_organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("sender_key_id", sa.String(96), sa.ForeignKey("organization_signing_keys.key_id"), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("commitment_nonce", sa.String(64), nullable=False),
        sa.Column("idempotency_key", sa.Uuid(), nullable=False),
        sa.Column("commitment_payload", JSON_T, nullable=False),
        sa.Column("sender_signature", sa.String(128), nullable=True),
        sa.Column("created_by_user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("signed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("commitment_nonce", name="uq_evidence_handover_nonce"),
        sa.UniqueConstraint("sender_organization_id", "idempotency_key", name="uq_handover_sender_idempotency"),
        sa.CheckConstraint("sender_organization_id <> receiver_organization_id", name="ck_handover_distinct_orgs"),
        sa.CheckConstraint("status IN ('draft', 'pending_registry', 'pending_acknowledgment', 'accepted', "
                           "'rejected', 'verification_incomplete', 'revoked')", name="ck_evidence_handover_status"),
    )
    op.create_index("ix_handovers_sender_status", "evidence_handovers", ["sender_organization_id", "status"])
    op.create_index("ix_handovers_receiver_status", "evidence_handovers", ["receiver_organization_id", "status"])
    op.create_index("ix_handovers_capsule_version", "evidence_handovers", ["capsule_version_id"])

    with op.batch_alter_table("registry_records") as batch:
        batch.drop_constraint("ck_registry_records_subject", type_="check")
        batch.create_check_constraint(
            "ck_registry_records_subject",
            "subject_type IN ('evidence_version', 'chain_checkpoint', 'capsule_version', 'handover_commitment')",
        )

    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
        CREATE FUNCTION trustmesh_protect_signing_key() RETURNS trigger AS $$
        BEGIN
          IF TG_OP = 'DELETE' OR
             NEW.id IS DISTINCT FROM OLD.id OR
             NEW.organization_id IS DISTINCT FROM OLD.organization_id OR
             NEW.key_id IS DISTINCT FROM OLD.key_id OR
             NEW.algorithm IS DISTINCT FROM OLD.algorithm OR
             NEW.public_key IS DISTINCT FROM OLD.public_key OR
             NEW.display_name IS DISTINCT FROM OLD.display_name OR
             NEW.registered_by_user_id IS DISTINCT FROM OLD.registered_by_user_id OR
             NEW.created_at IS DISTINCT FROM OLD.created_at OR
             (OLD.status = 'revoked' AND NEW.status IS DISTINCT FROM OLD.status) OR
             (NEW.status = 'active' AND NEW.revoked_at IS NOT NULL) OR
             (OLD.status IS DISTINCT FROM NEW.status AND NOT
               (OLD.status = 'active' AND NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL)) THEN
            RAISE EXCEPTION 'registered signing key material is immutable';
          END IF;
          RETURN NEW;
        END; $$ LANGUAGE plpgsql;
        """)
        op.execute("""
        CREATE TRIGGER organization_signing_keys_immutable BEFORE UPDATE OR DELETE
          ON organization_signing_keys FOR EACH ROW EXECUTE FUNCTION trustmesh_protect_signing_key();
        """)
        op.execute("""
        CREATE FUNCTION trustmesh_protect_handover_commitment() RETURNS trigger AS $$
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
        op.execute("""
        CREATE TRIGGER evidence_handovers_commitment_immutable BEFORE UPDATE OR DELETE
          ON evidence_handovers FOR EACH ROW EXECUTE FUNCTION trustmesh_protect_handover_commitment();
        """)
    elif op.get_bind().dialect.name == "sqlite":
        op.execute("""
        CREATE TRIGGER organization_signing_keys_immutable BEFORE UPDATE ON organization_signing_keys
        WHEN OLD.id != NEW.id OR OLD.organization_id != NEW.organization_id OR OLD.key_id != NEW.key_id
          OR OLD.algorithm != NEW.algorithm OR OLD.public_key != NEW.public_key
          OR OLD.display_name != NEW.display_name OR OLD.registered_by_user_id != NEW.registered_by_user_id
          OR OLD.created_at != NEW.created_at OR (OLD.status = 'revoked' AND OLD.status != NEW.status)
          OR (NEW.status = 'active' AND NEW.revoked_at IS NOT NULL)
          OR (OLD.status != NEW.status AND NOT (OLD.status = 'active' AND NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL))
        BEGIN SELECT RAISE(ABORT, 'registered signing key material is immutable'); END;
        """)
        op.execute("""
        CREATE TRIGGER organization_signing_keys_no_delete BEFORE DELETE ON organization_signing_keys
        BEGIN SELECT RAISE(ABORT, 'registered signing keys are immutable'); END;
        """)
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
          OR (OLD.status != NEW.status AND NOT
            ((OLD.status = 'draft' AND NEW.status = 'pending_registry')
             OR (OLD.status = 'pending_registry' AND NEW.status IN ('pending_acknowledgment', 'verification_incomplete', 'revoked'))
             OR (OLD.status = 'pending_acknowledgment' AND NEW.status IN ('accepted', 'rejected', 'verification_incomplete', 'revoked'))))
        BEGIN SELECT RAISE(ABORT, 'handover commitment is immutable'); END;
        """)
        op.execute("""
        CREATE TRIGGER evidence_handovers_no_delete BEFORE DELETE ON evidence_handovers
        BEGIN SELECT RAISE(ABORT, 'handover records are immutable'); END;
        """)


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS evidence_handovers_commitment_immutable ON evidence_handovers")
        op.execute("DROP FUNCTION IF EXISTS trustmesh_protect_handover_commitment()")
        op.execute("DROP TRIGGER IF EXISTS organization_signing_keys_immutable ON organization_signing_keys")
        op.execute("DROP FUNCTION IF EXISTS trustmesh_protect_signing_key()")
    elif dialect == "sqlite":
        for name in ("evidence_handovers_no_delete", "evidence_handovers_commitment_immutable",
                     "organization_signing_keys_no_delete", "organization_signing_keys_immutable"):
            op.execute(f"DROP TRIGGER IF EXISTS {name}")
    with op.batch_alter_table("registry_records") as batch:
        batch.drop_constraint("ck_registry_records_subject", type_="check")
        batch.create_check_constraint("ck_registry_records_subject",
                                      "subject_type IN ('evidence_version', 'chain_checkpoint', 'capsule_version')")
    op.drop_index("ix_handovers_capsule_version", table_name="evidence_handovers")
    op.drop_index("ix_handovers_receiver_status", table_name="evidence_handovers")
    op.drop_index("ix_handovers_sender_status", table_name="evidence_handovers")
    op.drop_table("evidence_handovers")
    op.drop_index("ix_org_signing_keys_org_status", table_name="organization_signing_keys")
    op.drop_table("organization_signing_keys")
