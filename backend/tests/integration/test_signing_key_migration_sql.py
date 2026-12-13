"""Regression tests for PostgreSQL-only SQL in migration 0005."""
import importlib.util
import re
from pathlib import Path
from types import SimpleNamespace

import pytest


MIGRATION_PATH = Path(__file__).resolve().parents[2] / "alembic" / "versions" / "0005_signing_key_proof.py"
SPEC = importlib.util.spec_from_file_location("migration_0005_signing_key_proof", MIGRATION_PATH)
assert SPEC is not None and SPEC.loader is not None
MIGRATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MIGRATION)

MIGRATION_0007_PATH = Path(__file__).resolve().parents[2] / "alembic" / "versions" / "0007_signing_key_revocation_guard.py"
SPEC_0007 = importlib.util.spec_from_file_location("migration_0007_signing_key_revocation_guard", MIGRATION_0007_PATH)
assert SPEC_0007 is not None and SPEC_0007.loader is not None
MIGRATION_0007 = importlib.util.module_from_spec(SPEC_0007)
SPEC_0007.loader.exec_module(MIGRATION_0007)


@pytest.mark.parametrize("proof_column", [True, False])
def test_postgresql_signing_key_trigger_sql_has_valid_disjunction(monkeypatch, proof_column):
    statements = []
    bind = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
    alembic_ops = SimpleNamespace(get_bind=lambda: bind, execute=statements.append)
    monkeypatch.setattr(MIGRATION, "op", alembic_ops)

    MIGRATION._replace_signing_key_protection(proof_column=proof_column)

    assert len(statements) == 1
    sql = statements[0]
    assert re.search(r"\bOR\s+OR\b", sql) is None
    assert "CREATE OR REPLACE FUNCTION trustmesh_protect_signing_key()" in sql
    assert "NEW.created_at IS DISTINCT FROM OLD.created_at OR" in sql
    assert "(OLD.status = 'revoked' AND" in sql
    assert "NEW.status IS DISTINCT FROM OLD.status OR" in sql
    assert "NEW.revoked_at IS DISTINCT FROM OLD.revoked_at" in sql
    assert ("NEW.proof_of_possession_verified_at IS DISTINCT FROM OLD.proof_of_possession_verified_at" in sql) is proof_column


def test_postgresql_repair_migration_replaces_function_with_revocation_time_guard(monkeypatch):
    statements = []
    bind = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
    alembic_ops = SimpleNamespace(get_bind=lambda: bind, execute=statements.append)
    monkeypatch.setattr(MIGRATION_0007, "op", alembic_ops)

    MIGRATION_0007.upgrade()

    assert len(statements) == 1
    sql = statements[0]
    assert re.search(r"\bOR\s+OR\b", sql) is None
    assert "CREATE OR REPLACE FUNCTION trustmesh_protect_signing_key()" in sql
    assert "NEW.revoked_at IS DISTINCT FROM OLD.revoked_at" in sql
    assert "OLD.status = 'revoked'" in sql
