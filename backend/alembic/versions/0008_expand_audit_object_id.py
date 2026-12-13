"""Allow full namespaced signing-key IDs in the append-only audit log.

Revision ID: 0008
Revises: 0007
"""
import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def _restore_sqlite_append_only_triggers() -> None:
    for action in ("UPDATE", "DELETE"):
        name = f"audit_logs_no_{action.lower()}"
        op.execute(
            f"CREATE TRIGGER IF NOT EXISTS {name} BEFORE {action} ON audit_logs "
            "BEGIN SELECT RAISE(ABORT, 'append-only table'); END"
        )


def _refuse_loss_on_downgrade() -> None:
    count = op.get_bind().execute(
        sa.text("SELECT count(*) FROM audit_logs WHERE object_id IS NOT NULL AND length(object_id) > 64")
    ).scalar_one()
    if count:
        raise RuntimeError("cannot narrow audit_logs.object_id: rows contain identifiers longer than 64 characters")


def upgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        with op.batch_alter_table("audit_logs") as batch:
            batch.alter_column(
                "object_id", existing_type=sa.String(64), type_=sa.String(255), existing_nullable=True,
            )
        # SQLite batch mode rebuilds the table, so restore the local append-only guards.
        _restore_sqlite_append_only_triggers()
        return
    op.alter_column(
        "audit_logs", "object_id", existing_type=sa.String(64), type_=sa.String(255), existing_nullable=True,
    )


def downgrade() -> None:
    _refuse_loss_on_downgrade()
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        with op.batch_alter_table("audit_logs") as batch:
            batch.alter_column(
                "object_id", existing_type=sa.String(255), type_=sa.String(64), existing_nullable=True,
            )
        _restore_sqlite_append_only_triggers()
        return
    op.alter_column(
        "audit_logs", "object_id", existing_type=sa.String(255), type_=sa.String(64), existing_nullable=True,
    )
