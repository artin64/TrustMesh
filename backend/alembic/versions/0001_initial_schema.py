"""Initial schema (14 tables), constraints, indexes and append-only triggers.

Revision ID: 0001
Revises:
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

JSON_T = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
ROLES = ("owner", "security_admin", "security_analyst", "auditor", "viewer")
INCIDENT_STATUSES = ("draft", "reported", "notified", "acknowledged", "in_progress", "resolved", "closed")
APPEND_ONLY = ("evidence_events", "audit_logs", "acknowledgments", "evidence_versions")


def _in(col, values):
    return f"{col} IN ({', '.join(repr(v) for v in values)})"


def _id():
    return sa.Column("id", sa.Uuid(), primary_key=True, nullable=False)


def _ts(name, nullable=False):
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def _ref(name, target, nullable=False):
    return sa.Column(name, sa.Uuid(), sa.ForeignKey(target), nullable=nullable)


def _s(name, n, nullable=False):
    return sa.Column(name, sa.String(n), nullable=nullable)


def _chain_cols():
    return [_s("chain_key", 80), sa.Column("seq", sa.Integer(), nullable=False), _s("event_type", 64),
            _s("object_type", 32), _s("object_id", 64, True), sa.Column("payload", JSON_T, nullable=False),
            _ts("created_at"), _s("prev_hash", 64), _s("event_hash", 64)]


def upgrade() -> None:
    op.create_table(
        "users", _id(), _s("email", 320), _s("full_name", 200), _s("password_hash", 255),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("failed_login_count", sa.Integer(), nullable=False),
        _ts("locked_until", True), _ts("last_login_at", True), _ts("email_verified_at", True),
        _ts("password_changed_at"), _ts("created_at"),
        sa.UniqueConstraint("email", name="uq_users_email"))
    op.create_table(
        "organizations", _id(), _s("name", 200), _s("slug", 63), _s("status", 16),
        _ref("created_by_user_id", "users.id", True), _ts("created_at"),
        sa.UniqueConstraint("slug", name="uq_organizations_slug"),
        sa.CheckConstraint(_in("status", ("active", "suspended")), name="ck_organizations_status"))
    op.create_index("uq_organizations_name_lower", "organizations", [sa.text("lower(name)")], unique=True)
    op.create_table(
        "memberships", _id(), _ref("organization_id", "organizations.id"), _ref("user_id", "users.id"),
        _s("role", 24), _s("status", 16), _ref("invited_by_user_id", "users.id", True), _ts("created_at"),
        sa.UniqueConstraint("organization_id", "user_id", name="uq_memberships_org_user"),
        sa.CheckConstraint(_in("role", ROLES), name="ck_memberships_role"),
        sa.CheckConstraint(_in("status", ("active", "removed")), name="ck_memberships_status"))
    op.create_index("ix_memberships_user_status", "memberships", ["user_id", "status"])
    op.create_table(
        "invitations", _id(), _ref("organization_id", "organizations.id"), _s("email", 320), _s("role", 24),
        _s("token_hash", 64), _s("status", 16), _ref("invited_by_user_id", "users.id"), _ts("created_at"),
        _ts("expires_at"), _ts("responded_at", True), _ref("accepted_by_user_id", "users.id", True),
        sa.UniqueConstraint("token_hash", name="uq_invitations_token_hash"),
        sa.CheckConstraint(_in("role", ROLES), name="ck_invitations_role"),
        sa.CheckConstraint(_in("status", ("pending", "accepted", "declined", "revoked")), name="ck_invitations_status"))
    op.create_index("ix_invitations_org_status", "invitations", ["organization_id", "status"])
    op.create_table(
        "sessions", _id(), _ref("user_id", "users.id"), _s("token_hash", 64),
        _ref("active_organization_id", "organizations.id", True), _ts("created_at"), _ts("last_seen_at"),
        _ts("expires_at"), _ts("revoked_at", True), _s("ip", 64, True), _s("user_agent", 256, True),
        sa.UniqueConstraint("token_hash", name="uq_sessions_token_hash"))
    op.create_index("ix_sessions_user", "sessions", ["user_id"])
    op.create_table(
        "password_resets", _id(), _ref("user_id", "users.id"), _s("token_hash", 64), _ts("created_at"),
        _ts("expires_at"), _ts("used_at", True),
        sa.UniqueConstraint("token_hash", name="uq_password_resets_token_hash"))
    op.create_index("ix_password_resets_user", "password_resets", ["user_id"])
    op.create_table(
        "incidents", _id(), _s("reference", 24), _s("title", 200), sa.Column("description", sa.Text(), nullable=False),
        _s("severity", 16), _s("status", 16), _ref("reporting_organization_id", "organizations.id"),
        _ref("notified_organization_id", "organizations.id", True), _ref("created_by_user_id", "users.id"),
        _ts("created_at"), _ts("updated_at"), _ts("reported_at", True), _ts("notified_at", True),
        _ts("acknowledged_at", True), _ts("resolved_at", True), _ts("closed_at", True),
        sa.UniqueConstraint("reference", name="uq_incidents_reference"),
        sa.CheckConstraint(_in("status", INCIDENT_STATUSES), name="ck_incidents_status"),
        sa.CheckConstraint(_in("severity", ("low", "medium", "high", "critical")), name="ck_incidents_severity"),
        sa.CheckConstraint("notified_organization_id IS NULL OR notified_organization_id <> reporting_organization_id",
                           name="ck_incidents_distinct_orgs"))
    op.create_index("ix_incidents_reporter_status", "incidents", ["reporting_organization_id", "status"])
    op.create_index("ix_incidents_notified_status", "incidents", ["notified_organization_id", "status"])
    op.create_table(
        "evidence", _id(), _ref("incident_id", "incidents.id"), _ref("owner_organization_id", "organizations.id"),
        _s("title", 200), sa.Column("description", sa.Text(), nullable=False), _s("visibility", 16),
        _ref("created_by_user_id", "users.id"), _ts("created_at"),
        sa.CheckConstraint(_in("visibility", ("private", "shared")), name="ck_evidence_visibility"))
    op.create_index("ix_evidence_incident", "evidence", ["incident_id"])
    op.create_index("ix_evidence_owner", "evidence", ["owner_organization_id"])
    op.create_table(
        "evidence_versions", _id(), _ref("evidence_id", "evidence.id"),
        sa.Column("version_number", sa.Integer(), nullable=False), _s("original_filename", 255),
        _s("storage_key", 32), sa.Column("size_bytes", sa.BigInteger(), nullable=False), _s("sha256", 64),
        _s("detected_kind", 16), _s("mime_type", 128), _ref("uploaded_by_user_id", "users.id"), _ts("created_at"),
        sa.UniqueConstraint("evidence_id", "version_number", name="uq_evidence_versions_number"),
        sa.UniqueConstraint("storage_key", name="uq_evidence_versions_storage_key"))
    op.create_index("ix_evidence_versions_sha256", "evidence_versions", ["sha256"])
    op.create_table(
        "evidence_events", _id(), _ref("incident_id", "incidents.id"), _ref("actor_user_id", "users.id", True),
        _ref("organization_id", "organizations.id", True), *_chain_cols(),
        sa.UniqueConstraint("chain_key", "seq", name="uq_evidence_events_chain_seq"),
        sa.UniqueConstraint("event_hash", name="uq_evidence_events_hash"))
    op.create_index("ix_evidence_events_incident_seq", "evidence_events", ["incident_id", "seq"])
    op.create_table(
        "audit_logs", _id(), _ref("actor_user_id", "users.id", True), _ref("organization_id", "organizations.id", True),
        *_chain_cols(),
        sa.UniqueConstraint("chain_key", "seq", name="uq_audit_logs_chain_seq"),
        sa.UniqueConstraint("event_hash", name="uq_audit_logs_hash"))
    op.create_index("ix_audit_logs_org_seq", "audit_logs", ["organization_id", "seq"])
    op.create_table(
        "acknowledgments", _id(), _ref("incident_id", "incidents.id"), _ref("evidence_id", "evidence.id", True),
        _ref("evidence_version_id", "evidence_versions.id", True), _ref("organization_id", "organizations.id"),
        _ref("user_id", "users.id"), _s("action", 16), sa.Column("comment", sa.Text(), nullable=False),
        _s("evidence_sha256", 64, True), _s("referenced_event_hash", 64, True),
        _ref("event_id", "evidence_events.id"), _ts("created_at"),
        sa.CheckConstraint(_in("action", ("acknowledged", "rejected", "commented")), name="ck_acknowledgments_action"))
    op.create_index("ix_acknowledgments_incident", "acknowledgments", ["incident_id"])
    op.create_index("ix_acknowledgments_org", "acknowledgments", ["organization_id"])
    op.create_table(
        "registry_records", _id(), _ref("organization_id", "organizations.id"), _ref("incident_id", "incidents.id", True),
        _s("subject_type", 24), sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("payload", JSON_T, nullable=False), _s("payload_sha256", 64), _s("status", 16),
        sa.Column("attempts", sa.Integer(), nullable=False), sa.Column("ambiguous_attempts", sa.Integer(), nullable=False),
        _ts("next_attempt_at"), _ts("last_attempt_at", True), _s("last_error_code", 48, True),
        _s("last_error_message", 500, True), _s("external_id", 512, True), _s("external_receipt", 512, True),
        _s("external_checksum", 256, True), sa.Column("external_version", sa.Integer(), nullable=True),
        _s("registry_endpoint", 255, True), sa.Column("response", JSON_T, nullable=True),
        _ts("registered_at", True), _ts("readback_verified_at", True), _ts("created_at"), _ts("updated_at"),
        sa.UniqueConstraint("subject_type", "subject_id", name="uq_registry_records_subject"),
        sa.CheckConstraint(_in("status", ("pending", "submitting", "retry_scheduled", "submitted", "registered", "failed")),
                           name="ck_registry_records_status"),
        sa.CheckConstraint(_in("subject_type", ("evidence_version", "chain_checkpoint")), name="ck_registry_records_subject"))
    op.create_index("ix_registry_records_due", "registry_records", ["status", "next_attempt_at"])
    op.create_index("ix_registry_records_incident", "registry_records", ["incident_id"])
    op.create_index("ix_registry_records_external", "registry_records", ["external_id"])
    op.create_table(
        "notification_events", _id(), _ref("recipient_user_id", "users.id"), _ref("organization_id", "organizations.id", True),
        _s("kind", 48), _s("title", 200), sa.Column("body", sa.Text(), nullable=False), _s("object_type", 32, True),
        _s("object_id", 64, True), _ts("created_at"), _ts("read_at", True), _s("email_status", 16), _s("email_error", 300, True),
        sa.CheckConstraint(_in("email_status", ("not_requested", "pending", "sent", "failed")), name="ck_notifications_email_status"))
    op.create_index("ix_notifications_recipient", "notification_events", ["recipient_user_id", "read_at"])

    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            "CREATE OR REPLACE FUNCTION trustmesh_forbid_mutation() RETURNS trigger AS $$ "
            "BEGIN RAISE EXCEPTION 'append-only table: UPDATE, DELETE and TRUNCATE are forbidden'; END; "
            "$$ LANGUAGE plpgsql")
        for t in APPEND_ONLY:
            op.execute(f"CREATE TRIGGER {t}_append_only BEFORE UPDATE OR DELETE ON {t} "
                       f"FOR EACH ROW EXECUTE FUNCTION trustmesh_forbid_mutation()")
            op.execute(f"CREATE TRIGGER {t}_no_truncate BEFORE TRUNCATE ON {t} "
                       f"FOR EACH STATEMENT EXECUTE FUNCTION trustmesh_forbid_mutation()")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for t in APPEND_ONLY:
            op.execute(f"DROP TRIGGER IF EXISTS {t}_append_only ON {t}")
            op.execute(f"DROP TRIGGER IF EXISTS {t}_no_truncate ON {t}")
        op.execute("DROP FUNCTION IF EXISTS trustmesh_forbid_mutation()")
    for t in ("notification_events", "registry_records", "acknowledgments", "audit_logs", "evidence_events",
              "evidence_versions", "evidence", "incidents", "password_resets", "sessions", "invitations",
              "memberships", "organizations", "users"):
        op.drop_table(t)
