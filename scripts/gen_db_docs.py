#!/usr/bin/env python3
"""Generates the table reference in docs/DATABASE.md from backend/app/models.py (AST only)."""
import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
tree = ast.parse((ROOT / "backend/app/models.py").read_text(encoding="utf-8"))
classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}


def cols_of(cls):
    rows = []
    for b in cls.body:
        if isinstance(b, ast.AnnAssign) and isinstance(b.target, ast.Name):
            if isinstance(b.value, ast.Call) and getattr(b.value.func, "id", "") == "relationship":
                continue
            typ = ast.unparse(b.annotation).replace("Mapped[", "").rstrip("]").replace("'", "")
            notes = []
            for c in [c for c in ast.walk(b.value) if isinstance(c, ast.Call)] if b.value is not None else []:
                if getattr(c.func, "id", "") == "ForeignKey":
                    notes.append("FK → " + c.args[0].value)
                if getattr(c.func, "id", "") == "_uuid_pk":
                    notes.append("PK")
            if b.value is not None and "primary_key=True" in ast.unparse(b.value):
                notes.append("PK")
            if "Optional" in typ:
                notes.append("nullable")
            rows.append((b.target.id, typ.replace("Optional[", "").replace("]", ""), ", ".join(dict.fromkeys(notes))))
    return rows


def constraints(cls):
    names = []
    for b in cls.body:
        if isinstance(b, ast.Assign) and getattr(b.targets[0], "id", "") == "__table_args__":
            for el in b.value.elts:
                kind = el.func.id
                name = next((k.value.value for k in el.keywords if k.arg == "name"), None) or (el.args[0].value if kind == "Index" else "?")
                names.append(f"{kind} `{name}`")
    return names


out = []
for name, cls in classes.items():
    table = next((b.value.value for b in cls.body if isinstance(b, ast.Assign) and getattr(b.targets[0], "id", "") == "__tablename__"), None)
    if not table:
        continue
    cols = cols_of(cls)
    for base in cls.bases:
        if isinstance(base, ast.Name) and base.id in classes and base.id.startswith("_"):
            cols += cols_of(classes[base.id])
    out.append(f"### `{table}`\n\n| Column | Type | Notes |\n|---|---|---|")
    out += [f"| `{c}` | {t} | {n} |" for c, t, n in cols]
    cons = constraints(cls)
    out.append("\n" + ("Constraints and indexes: " + "; ".join(cons) + "." if cons else "") + "\n")
doc = ROOT / "docs/DATABASE.md"
text = doc.read_text(encoding="utf-8")
a, b = text.index("<!-- BEGIN TABLES -->") + len("<!-- BEGIN TABLES -->"), text.index("<!-- END TABLES -->")
doc.write_text(text[:a] + "\n" + "\n".join(out) + "\n" + text[b:], encoding="utf-8", newline="\n")
print("updated DATABASE.md with", sum(1 for l in out if l.startswith("### ")), "tables")
