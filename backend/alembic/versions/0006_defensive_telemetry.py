"""Authenticated, tenant-bound Suricata EVE observations.

Revision ID: 0006
Revises: 0005
"""
import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def _install_guards() -> None:
    dialect = op.get_bind().dialect.name
    tables = ("telemetry_events", "telemetry_event_incidents", "telemetry_event_evidence")
    if dialect == "postgresql":
        op.execute("""
        CREATE OR REPLACE FUNCTION trustmesh_telemetry_append_only() RETURNS trigger AS $$
        BEGIN RAISE EXCEPTION 'telemetry source records and links are append-only'; END;
        $$ LANGUAGE plpgsql;
        """)
        for table in tables:
            op.execute(f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
                       "FOR EACH ROW EXECUTE FUNCTION trustmesh_telemetry_append_only()")
        op.execute("""
        CREATE OR REPLACE FUNCTION trustmesh_protect_telemetry_sensor() RETURNS trigger AS $$
        DECLARE hash_changed boolean;
        BEGIN
          hash_changed := OLD.credential_hash IS DISTINCT FROM NEW.credential_hash;
          IF TG_OP = 'DELETE' OR
             NEW.id IS DISTINCT FROM OLD.id OR
             NEW.organization_id IS DISTINCT FROM OLD.organization_id OR
             NEW.display_name IS DISTINCT FROM OLD.display_name OR
             NEW.source_type IS DISTINCT FROM OLD.source_type OR
             NEW.ingestion_mode IS DISTINCT FROM OLD.ingestion_mode OR
             NEW.created_by_user_id IS DISTINCT FROM OLD.created_by_user_id OR
             NEW.created_at IS DISTINCT FROM OLD.created_at OR
             NEW.event_count < OLD.event_count OR
             (OLD.status = 'revoked' AND
               (NEW.status IS DISTINCT FROM OLD.status OR hash_changed OR
                NEW.credential_version IS DISTINCT FROM OLD.credential_version OR
                NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)) OR
             (hash_changed AND NOT
               (OLD.status = 'active' AND NEW.status IN ('active','revoked') AND
                NEW.credential_version = OLD.credential_version + 1)) OR
             (NEW.credential_version IS DISTINCT FROM OLD.credential_version AND NOT hash_changed) OR
             (OLD.status IS DISTINCT FROM NEW.status AND NOT
               (OLD.status = 'active' AND NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL)) OR
             (NEW.status = 'active' AND NEW.revoked_by_user_id IS NOT NULL) THEN
            RAISE EXCEPTION 'sensor identity is immutable; rotate or revoke through the authorized API';
          END IF;
          RETURN NEW;
        END; $$ LANGUAGE plpgsql;
        """)
        op.execute("CREATE TRIGGER telemetry_sensors_protected BEFORE UPDATE OR DELETE ON telemetry_sensors "
                   "FOR EACH ROW EXECUTE FUNCTION trustmesh_protect_telemetry_sensor()")
    elif dialect == "sqlite":
        for table in tables:
            op.execute(f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} "
                       f"BEGIN SELECT RAISE(ABORT, 'append-only telemetry record'); END")
            op.execute(f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} "
                       f"BEGIN SELECT RAISE(ABORT, 'append-only telemetry record'); END")
        op.execute("""
        CREATE TRIGGER telemetry_sensors_protected BEFORE UPDATE ON telemetry_sensors
        WHEN OLD.id != NEW.id OR OLD.organization_id != NEW.organization_id OR
          OLD.display_name != NEW.display_name OR OLD.source_type != NEW.source_type OR
          OLD.ingestion_mode != NEW.ingestion_mode OR OLD.created_by_user_id != NEW.created_by_user_id OR
          OLD.created_at != NEW.created_at OR NEW.event_count < OLD.event_count OR
          (OLD.status = 'revoked' AND (OLD.status != NEW.status OR OLD.credential_hash != NEW.credential_hash OR
            OLD.credential_version != NEW.credential_version OR OLD.revoked_at IS NOT NEW.revoked_at)) OR
          (OLD.credential_hash != NEW.credential_hash AND NOT
            (OLD.status = 'active' AND NEW.status IN ('active','revoked') AND
             NEW.credential_version = OLD.credential_version + 1)) OR
          (OLD.credential_version != NEW.credential_version AND OLD.credential_hash = NEW.credential_hash) OR
          (OLD.status != NEW.status AND NOT
            (OLD.status = 'active' AND NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL)) OR
          (NEW.status = 'active' AND NEW.revoked_by_user_id IS NOT NULL)
        BEGIN SELECT RAISE(ABORT, 'sensor identity is immutable; rotate or revoke through the authorized API'); END;
        """)
        op.execute("CREATE TRIGGER telemetry_sensors_no_delete BEFORE DELETE ON telemetry_sensors "
                   "BEGIN SELECT RAISE(ABORT, 'sensor registrations are immutable'); END")


def upgrade() -> None:
    op.create_table(
        "telemetry_sensors",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("display_name", sa.String(120), nullable=False),
        sa.Column("source_type", sa.String(32), nullable=False),
        sa.Column("ingestion_mode", sa.String(16), nullable=False),
        sa.Column("credential_hash", sa.String(64), nullable=False),
        sa.Column("credential_version", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("event_count", sa.BigInteger(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", sa.Uuid(), nullable=True),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["revoked_by_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "display_name", name="uq_telemetry_sensors_org_name"),
        sa.CheckConstraint("source_type = 'suricata_eve'", name="ck_telemetry_sensor_source"),
        sa.CheckConstraint("ingestion_mode IN ('LIVE','REPLAY','FILE_INGEST','SYNTHETIC')",
                           name="ck_telemetry_sensor_mode"),
        sa.CheckConstraint("status IN ('active','revoked')", name="ck_telemetry_sensor_status"),
        sa.CheckConstraint("credential_version >= 1", name="ck_telemetry_sensor_credential_version"),
        sa.CheckConstraint("event_count >= 0", name="ck_telemetry_sensor_event_count"),
        sa.CheckConstraint("(status = 'active' AND revoked_at IS NULL) OR "
                           "(status = 'revoked' AND revoked_at IS NOT NULL)", name="ck_telemetry_sensor_revocation"),
    )
    op.create_index("ix_telemetry_sensors_org_status", "telemetry_sensors", ["organization_id", "status"])
    op.create_table(
        "telemetry_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("sensor_id", sa.Uuid(), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_digest", sa.String(64), nullable=False),
        sa.Column("raw_record", sa.LargeBinary(), nullable=False),
        sa.Column("src_ip", sa.String(45), nullable=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dest_ip", sa.String(45), nullable=True),
        sa.Column("dest_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(32), nullable=True),
        sa.Column("flow_id", sa.String(24), nullable=True),
        sa.Column("signature", sa.String(512), nullable=True),
        sa.Column("signature_id", sa.BigInteger(), nullable=True),
        sa.Column("category", sa.String(256), nullable=True),
        sa.Column("engine_severity", sa.Integer(), nullable=True),
        sa.Column("source_ref", sa.String(512), nullable=True),
        sa.ForeignKeyConstraint(["sensor_id"], ["telemetry_sensors.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("sensor_id", "source_digest", name="uq_telemetry_event_sensor_digest"),
        sa.CheckConstraint("length(source_digest) = 64", name="ck_telemetry_event_digest_length"),
        sa.CheckConstraint("length(raw_record) BETWEEN 1 AND 65536", name="ck_telemetry_event_raw_size"),
        sa.CheckConstraint("src_port IS NULL OR src_port BETWEEN 0 AND 65535", name="ck_telemetry_event_src_port"),
        sa.CheckConstraint("dest_port IS NULL OR dest_port BETWEEN 0 AND 65535", name="ck_telemetry_event_dest_port"),
        sa.CheckConstraint("signature_id IS NULL OR signature_id >= 0", name="ck_telemetry_event_signature_id"),
        sa.CheckConstraint("engine_severity IS NULL OR engine_severity BETWEEN 1 AND 255",
                           name="ck_telemetry_event_engine_severity"),
    )
    op.create_index("ix_telemetry_event_sensor_observed", "telemetry_events", ["sensor_id", "observed_at"])
    op.create_index("ix_telemetry_event_type_observed", "telemetry_events", ["event_type", "observed_at"])
    op.create_index("ix_telemetry_event_src_ip", "telemetry_events", ["src_ip"])
    op.create_index("ix_telemetry_event_dest_ip", "telemetry_events", ["dest_ip"])
    op.create_index("ix_telemetry_event_signature_id", "telemetry_events", ["signature_id"])
    op.create_table(
        "telemetry_event_incidents",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("linked_by_user_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["event_id"], ["telemetry_events.id"]),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"]),
        sa.ForeignKeyConstraint(["linked_by_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_id", "incident_id", name="uq_telemetry_event_incident"),
    )
    op.create_index("ix_telemetry_event_incidents_org", "telemetry_event_incidents", ["organization_id", "created_at"])
    op.create_index("ix_telemetry_event_incidents_incident", "telemetry_event_incidents", ["incident_id"])
    op.create_table(
        "telemetry_event_evidence",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_version_id", sa.Uuid(), nullable=False),
        sa.Column("linked_by_user_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["event_id"], ["telemetry_events.id"]),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence.id"]),
        sa.ForeignKeyConstraint(["evidence_version_id"], ["evidence_versions.id"]),
        sa.ForeignKeyConstraint(["linked_by_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_id", "evidence_version_id", name="uq_telemetry_event_evidence_version"),
    )
    op.create_index("ix_telemetry_event_evidence_org", "telemetry_event_evidence", ["organization_id", "created_at"])
    op.create_index("ix_telemetry_event_evidence_evidence", "telemetry_event_evidence", ["evidence_id"])
    _install_guards()


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        for table in ("telemetry_events", "telemetry_event_incidents", "telemetry_event_evidence"):
            op.execute(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}")
        op.execute("DROP TRIGGER IF EXISTS telemetry_sensors_protected ON telemetry_sensors")
        op.execute("DROP FUNCTION IF EXISTS trustmesh_telemetry_append_only()")
        op.execute("DROP FUNCTION IF EXISTS trustmesh_protect_telemetry_sensor()")
    elif dialect == "sqlite":
        for table in ("telemetry_events", "telemetry_event_incidents", "telemetry_event_evidence"):
            op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update")
            op.execute(f"DROP TRIGGER IF EXISTS {table}_no_delete")
        op.execute("DROP TRIGGER IF EXISTS telemetry_sensors_protected")
        op.execute("DROP TRIGGER IF EXISTS telemetry_sensors_no_delete")
    for name, table in (
        ("ix_telemetry_event_evidence_evidence", "telemetry_event_evidence"),
        ("ix_telemetry_event_evidence_org", "telemetry_event_evidence"),
        ("ix_telemetry_event_incidents_incident", "telemetry_event_incidents"),
        ("ix_telemetry_event_incidents_org", "telemetry_event_incidents"),
        ("ix_telemetry_event_signature_id", "telemetry_events"),
        ("ix_telemetry_event_dest_ip", "telemetry_events"),
        ("ix_telemetry_event_src_ip", "telemetry_events"),
        ("ix_telemetry_event_type_observed", "telemetry_events"),
        ("ix_telemetry_event_sensor_observed", "telemetry_events"),
        ("ix_telemetry_sensors_org_status", "telemetry_sensors"),
    ):
        op.drop_index(name, table_name=table)
    op.drop_table("telemetry_event_evidence")
    op.drop_table("telemetry_event_incidents")
    op.drop_table("telemetry_events")
    op.drop_table("telemetry_sensors")
