"""Alembic migration 0001 applies and reverts cleanly (SQLite here; PostgreSQL triggers are in the same file
behind a dialect guard and must be exercised on PostgreSQL - see docs/TESTING.md)."""
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from app.core.db import Base

BACKEND = Path(__file__).resolve().parents[2]


def test_upgrade_and_downgrade(tmp_path):
    url = f"sqlite:///{tmp_path / 'migration.db'}"
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")
    engine = create_engine(url)
    with engine.connect() as connection:
        trigger_sql = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'organization_signing_keys_immutable'"
        ).scalar_one()
        assert "OLD.revoked_at IS NOT NEW.revoked_at" in trigger_sql
    tables = set(inspect(engine).get_table_names()) - {"alembic_version"}
    assert tables == set(Base.metadata.tables), "the migration creates exactly the tables the models define"
    audit_object_id = next(column for column in inspect(engine).get_columns("audit_logs")
                           if column["name"] == "object_id")
    assert audit_object_id["type"].length == 255
    with engine.connect() as connection:
        trigger_names = {row[0] for row in connection.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_logs'"
        )}
    assert {"audit_logs_no_update", "audit_logs_no_delete"} <= trigger_names
    for name, table in Base.metadata.tables.items():
        cols = {c["name"] for c in inspect(engine).get_columns(name)}
        assert cols == {c.name for c in table.columns}, name
    command.downgrade(cfg, "base")
    assert set(inspect(engine).get_table_names()) - {"alembic_version"} == set()


def test_upgrade_from_0006_repairs_existing_signing_key_trigger(tmp_path):
    url = f"sqlite:///{tmp_path / 'repair.db'}"
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "0006")

    engine = create_engine(url)
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER organization_signing_keys_immutable")
        connection.exec_driver_sql(
            "CREATE TRIGGER organization_signing_keys_immutable BEFORE UPDATE ON organization_signing_keys "
            "WHEN OLD.status = 'revoked' AND OLD.status != NEW.status "
            "BEGIN SELECT RAISE(ABORT, 'legacy trigger'); END"
        )

    command.upgrade(cfg, "head")
    with engine.connect() as connection:
        trigger_sql = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'organization_signing_keys_immutable'"
        ).scalar_one()
        assert "OLD.revoked_at IS NOT NEW.revoked_at" in trigger_sql
