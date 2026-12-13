"""Repair signing-key immutability trigger on already-upgraded databases.

Revision ID: 0007
Revises: 0006
"""
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


POSTGRES_FUNCTION = """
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
     (OLD.proof_of_possession_verified_at IS NOT NULL AND
       NEW.proof_of_possession_verified_at IS DISTINCT FROM OLD.proof_of_possession_verified_at) OR
     (OLD.status = 'revoked' AND
       NEW.proof_of_possession_verified_at IS DISTINCT FROM OLD.proof_of_possession_verified_at) OR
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
"""

SQLITE_TRIGGER = """
CREATE TRIGGER organization_signing_keys_immutable BEFORE UPDATE ON organization_signing_keys
WHEN OLD.id != NEW.id OR OLD.organization_id != NEW.organization_id OR OLD.key_id != NEW.key_id
  OR OLD.algorithm != NEW.algorithm OR OLD.public_key != NEW.public_key
  OR OLD.display_name != NEW.display_name OR OLD.registered_by_user_id != NEW.registered_by_user_id
  OR OLD.created_at != NEW.created_at
  OR (OLD.proof_of_possession_verified_at IS NOT NULL AND
      OLD.proof_of_possession_verified_at IS NOT NEW.proof_of_possession_verified_at)
  OR (OLD.status = 'revoked' AND OLD.proof_of_possession_verified_at IS NOT NEW.proof_of_possession_verified_at)
  OR (OLD.status = 'revoked' AND
      (OLD.status IS NOT NEW.status OR OLD.revoked_at IS NOT NEW.revoked_at))
  OR (NEW.status = 'active' AND NEW.revoked_at IS NOT NULL)
  OR (OLD.status IS NOT NEW.status AND NOT
      (OLD.status = 'active' AND NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL))
BEGIN SELECT RAISE(ABORT, 'registered signing key material is immutable'); END;
"""


def upgrade() -> None:
    """Reinstall the 0005 guard, including immutable revocation time.

    Revision 0005 was corrected after an earlier PostgreSQL deployment logged
    malformed SQL. Existing databases do not rerun edited migrations, so this
    forward-only revision repairs their trigger/function in place.
    """
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.execute(POSTGRES_FUNCTION)
    elif dialect == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS organization_signing_keys_immutable")
        op.execute(SQLITE_TRIGGER)


def downgrade() -> None:
    """Keep the corrected guard when returning to 0006; it is a stronger 0005 invariant."""
    pass
