"""First-class, versioned Evidence Capsules and Merkle commitments.

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

JSON_T = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "evidence_capsules",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id"), nullable=False),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('draft', 'sealed')", name="ck_evidence_capsules_status"),
    )
    op.create_index("ix_evidence_capsules_incident_org", "evidence_capsules", ["incident_id", "organization_id"])

    op.create_table(
        "evidence_capsule_draft_items",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("capsule_id", sa.Uuid(), sa.ForeignKey("evidence_capsules.id"), nullable=False),
        sa.Column("evidence_version_id", sa.Uuid(), sa.ForeignKey("evidence_versions.id"), nullable=False),
        sa.Column("added_by_user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("capsule_id", "evidence_version_id", name="uq_capsule_draft_item_version"),
    )
    op.create_index("ix_capsule_draft_items_capsule", "evidence_capsule_draft_items", ["capsule_id"])

    op.create_table(
        "evidence_capsule_versions",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("capsule_id", sa.Uuid(), sa.ForeignKey("evidence_capsules.id"), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("merkle_algorithm", sa.String(48), nullable=False),
        sa.Column("merkle_root", sa.String(64), nullable=False),
        sa.Column("manifest_sha256", sa.String(64), nullable=False),
        sa.Column("manifest_json", JSON_T, nullable=False),
        sa.Column("evidence_count", sa.Integer(), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("sealed_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("capsule_id", "version_number", name="uq_evidence_capsule_version_number"),
        sa.CheckConstraint("version_number >= 1", name="ck_evidence_capsule_version_positive"),
        sa.CheckConstraint("evidence_count >= 1", name="ck_evidence_capsule_version_nonempty"),
        sa.CheckConstraint("merkle_algorithm = 'trustmesh-merkle-sha256-v1'",
                           name="ck_evidence_capsule_merkle_algorithm"),
    )
    op.create_index("ix_evidence_capsule_versions_capsule", "evidence_capsule_versions", ["capsule_id"])

    with op.batch_alter_table("registry_records") as batch:
        batch.drop_constraint("ck_registry_records_subject", type_="check")
        batch.create_check_constraint(
            "ck_registry_records_subject",
            "subject_type IN ('evidence_version', 'chain_checkpoint', 'capsule_version')",
        )

    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.execute(
            "CREATE TRIGGER evidence_capsule_versions_append_only BEFORE UPDATE OR DELETE "
            "ON evidence_capsule_versions FOR EACH ROW EXECUTE FUNCTION trustmesh_forbid_mutation()"
        )
        op.execute(
            "CREATE TRIGGER evidence_capsule_versions_no_truncate BEFORE TRUNCATE "
            "ON evidence_capsule_versions FOR EACH STATEMENT EXECUTE FUNCTION trustmesh_forbid_mutation()"
        )
    elif dialect == "sqlite":
        for action in ("UPDATE", "DELETE"):
            name = f"evidence_capsule_versions_no_{action.lower()}"
            op.execute(
                f"CREATE TRIGGER {name} BEFORE {action} ON evidence_capsule_versions "
                "BEGIN SELECT RAISE(ABORT, 'append-only table'); END"
            )


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS evidence_capsule_versions_append_only ON evidence_capsule_versions")
        op.execute("DROP TRIGGER IF EXISTS evidence_capsule_versions_no_truncate ON evidence_capsule_versions")
    elif dialect == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS evidence_capsule_versions_no_update")
        op.execute("DROP TRIGGER IF EXISTS evidence_capsule_versions_no_delete")

    with op.batch_alter_table("registry_records") as batch:
        batch.drop_constraint("ck_registry_records_subject", type_="check")
        batch.create_check_constraint("ck_registry_records_subject",
                                      "subject_type IN ('evidence_version', 'chain_checkpoint')")
    op.drop_index("ix_evidence_capsule_versions_capsule", table_name="evidence_capsule_versions")
    op.drop_table("evidence_capsule_versions")
    op.drop_index("ix_capsule_draft_items_capsule", table_name="evidence_capsule_draft_items")
    op.drop_table("evidence_capsule_draft_items")
    op.drop_index("ix_evidence_capsules_incident_org", table_name="evidence_capsules")
    op.drop_table("evidence_capsules")
