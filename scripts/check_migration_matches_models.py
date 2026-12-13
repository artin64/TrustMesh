"""Static consistency check (no DB needed): compares table/column/constraint/index NAMES between
app/models.py and the Alembic migration. Types are covered by tests/integration/test_migrations.py."""
import ast, pathlib, re, sys

root = pathlib.Path(__file__).resolve().parents[1] / "backend"
models = (root / "app/models.py").read_text()
migrations = sorted((root / "alembic/versions").glob("*.py"))
migration_sources = [path.read_text() for path in migrations if path.name != "__init__.py"]
mig = "\n".join(migration_sources)

def model_tables():
    tree, out = ast.parse(models), {}
    mixin = []
    for n in tree.body:
        if isinstance(n, ast.ClassDef) and n.name == "_ChainedMixin":
            mixin = [b.target.id for b in n.body if isinstance(b, ast.AnnAssign)]
    for n in tree.body:
        if not isinstance(n, ast.ClassDef): continue
        tn = next((b.value.value for b in n.body if isinstance(b, ast.Assign) and getattr(b.targets[0], "id", "") == "__tablename__"), None)
        if not tn: continue
        is_rel = lambda b: isinstance(b.value, ast.Call) and getattr(b.value.func, 'id', '') == 'relationship'
        cols = [b.target.id for b in n.body if isinstance(b, ast.AnnAssign) and isinstance(b.target, ast.Name) and not is_rel(b)]
        if any(getattr(b, "id", "") == "_ChainedMixin" for b in n.bases): cols += mixin
        out[tn] = set(cols)
    return out

def migration_tables():
    out = {}
    chain = {"chain_key", "seq", "event_type", "object_type", "object_id", "payload", "created_at", "prev_hash", "event_hash"}
    for source in migration_sources:
        tree = ast.parse(source)
        up = next((f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == "upgrade"), None)
        if up is None:
            continue
        batch_additions = {}
        for node in ast.walk(up):
            if not isinstance(node, (ast.With, ast.AsyncWith)):
                continue
            for item in node.items:
                call_expr = item.context_expr
                if (isinstance(call_expr, ast.Call)
                        and getattr(call_expr.func, "attr", "") == "batch_alter_table"
                        and item.optional_vars is not None
                        and isinstance(item.optional_vars, ast.Name)
                        and call_expr.args and isinstance(call_expr.args[0], ast.Constant)):
                    table_name = call_expr.args[0].value
                    for child in ast.walk(node):
                        if (isinstance(child, ast.Call) and getattr(child.func, "attr", "") == "add_column"
                                and isinstance(getattr(child.func, "value", None), ast.Name)
                                and child.func.value.id == item.optional_vars.id and len(child.args) == 1):
                            batch_additions[id(child)] = (table_name, child.args[0])
        for call in ast.walk(up):
            if isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "create_table":
                if not call.args or not isinstance(call.args[0], ast.Constant):
                    continue
                name = call.args[0].value; cols = set()
                for a in call.args[1:]:
                    if isinstance(a, ast.Starred): cols |= chain; continue
                    if isinstance(a, ast.Call):
                        fn = getattr(a.func, "id", getattr(a.func, "attr", ""))
                        if fn == "_id": cols.add("id")
                        elif fn in ("_ts", "_ref", "_s") and a.args: cols.add(a.args[0].value)
                        elif fn == "Column": cols.add(a.args[0].value)
                out[name] = cols
            elif isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "add_column":
                batch_addition = batch_additions.get(id(call))
                if len(call.args) >= 2 and isinstance(call.args[0], ast.Constant):
                    table, column = call.args[0].value, call.args[1]
                elif batch_addition:
                    table, column = batch_addition
                else:
                    continue
                if isinstance(column, ast.Call) and column.args:
                    out.setdefault(table, set()).add(column.args[0].value)
    return out

mt, gt = model_tables(), migration_tables()
problems = []
for t in sorted(set(mt) | set(gt)):
    if t not in mt: problems.append(f"table {t} only in migration"); continue
    if t not in gt: problems.append(f"table {t} only in models"); continue
    if mt[t] != gt[t]:
        problems.append(f"{t}: models-only={sorted(mt[t]-gt[t])} migration-only={sorted(gt[t]-mt[t])}")
names = lambda src, pat: set(re.findall(pat, src))
for kind, pat in (("constraint/index", r'name="((?:uq|ck)_[a-z_0-9]+)"'), ("index", r'"(ix_[a-z_0-9]+)"'), ("index", r'"(uq_[a-z_0-9]+_lower)"')):
    a, b = names(models, pat), names(mig, pat)
    if a != b: problems.append(f"{kind}: models-only={sorted(a-b)} migration-only={sorted(b-a)}")
print("tables compared:", len(mt))
print("PROBLEMS:" if problems else "OK: migration and models agree on tables, columns, constraints and indexes")
for p in problems: print(" -", p)
sys.exit(1 if problems else 0)
