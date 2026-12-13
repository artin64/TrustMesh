"""Single-use Ed25519 proof-of-possession for organization signing keys.

Revision ID: 0005
Revises: 0004
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

JSON_T = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def _replace_signing_key_protection(*, proof_column: bool) -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        proof_guard = """(OLD.proof_of_possession_verified_at IS NOT NULL AND
               NEW.proof_of_possession_verified_at IS DISTINCT FROM OLD.proof_of_possession_verified_at) OR
             (OLD.status = 'revoked' AND
               NEW.proof_of_possession_verified_at IS DISTINCT FROM OLD.proof_of_possession_verified_at) OR""" if proof_column else ""
        op.execute(f"""
        CREATE OR REPLACE FUNCTION trustmesh_protect_signing_key() RETURNS trigger AS $$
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
             {proof_guard}
             (OLD.status = 'revoked' AND
               (NEW.status IS DISTINCT FROM OLD.status OR
                NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)) OR
             (NEW.status = 'active' AND NEW.revoked_at IS NOT NULL) OR
             (OLD.status IS DISTINCT FROM NEW.status AND NOT
               (OLD.status = 'active' AND NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL)) THEN
            RAISE EXCEPTION 'registered signing key material is immutable';
          END IF;
          RETURN NEW;
        END; $$ LANGUAGE plpgsql;
        """)
    elif dialect == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS organization_signing_keys_immutable")
        proof_guard = """OR (OLD.proof_of_possession_verified_at IS NOT NULL AND OLD.proof_of_possession_verified_at IS NOT NEW.proof_of_possession_verified_at)
          OR (OLD.status = 'revoked' AND OLD.proof_of_possession_verified_at IS NOT NEW.proof_of_possession_verified_at)
          """ if proof_column else ""
        op.execute(f"""
        CREATE TRIGGER organization_signing_keys_immutable BEFORE UPDATE ON organization_signing_keys
        WHEN OLD.id != NEW.id OR OLD.organization_id != NEW.organization_id OR OLD.key_id != NEW.key_id
          OR OLD.algorithm != NEW.algorithm OR OLD.public_key != NEW.public_key
          OR OLD.display_name != NEW.display_name OR OLD.registered_by_user_id != NEW.registered_by_user_id
          OR OLD.created_at != NEW.created_at {proof_guard}
          OR (OLD.status = 'revoked' AND OLD.status != NEW.status)
          OR (OLD.status = 'revoked' AND OLD.revoked_at IS NOT NEW.revoked_at)
          OR (NEW.status = 'active' AND NEW.revoked_at IS NOT NULL)
          OR (OLD.status != NEW.status AND NOT (OLD.status = 'active' AND NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL))
        BEGIN SELECT RAISE(ABORT, 'registered signing key material is immutable'); END;
        """)


def upgrade() -> None:
    # Existing keys remain available for historical verification, but the
    # nullable marker keeps them out of new signing/receipt operations until
    # an administrator re-proves possession of that same key.
    op.add_column("organization_signing_keys",
                  sa.Column("proof_of_possession_verified_at", sa.DateTime(timezone=True), nullable=True))
    _replace_signing_key_protection(proof_column=True)
    op.create_table(
        "organization_signing_key_challenges",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("key_id", sa.String(96), nullable=False),
        sa.Column("public_key", sa.String(64), nullable=False),
        sa.Column("display_name", sa.String(80), nullable=False),
        sa.Column("challenge_payload", JSON_T, nullable=False),
        sa.Column("requested_by_user_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["requested_by_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint("expires_at > created_at", name="ck_signing_key_challenge_expiry"),
    )
    op.create_index("ix_signing_key_challenges_org_expiry", "organization_signing_key_challenges",
                    ["organization_id", "expires_at"])


def downgrade() -> None:
    _replace_signing_key_protection(proof_column=False)
    op.drop_index("ix_signing_key_challenges_org_expiry", table_name="organization_signing_key_challenges")
    op.drop_table("organization_signing_key_challenges")
    op.drop_column("organization_signing_keys", "proof_of_possession_verified_at")
