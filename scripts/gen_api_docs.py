#!/usr/bin/env python3
"""Regenerates the endpoint table (docs/API.md) and the role/permission matrix (docs/SECURITY.md) FROM THE CODE.
Uses only ast + app.core.rbac (pure), so it runs without the web framework installed."""
import ast
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.core.rbac import ROLE_PERMISSIONS, Permission, Role  # noqa: E402

METHODS = {"get", "post", "patch", "put", "delete"}


def endpoints():
    rows = []
    for path in sorted((ROOT / "backend/app/modules").glob("*/router.py")):
        tree = ast.parse(path.read_text())
        prefixes = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and getattr(node.value.func, "id", "") == "APIRouter":
                prefix = next((k.value.value for k in node.value.keywords if k.arg == "prefix"), "")
                prefixes[node.targets[0].id] = prefix
        for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            for dec in fn.decorator_list:
                if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in METHODS
                        and isinstance(dec.func.value, ast.Name) and dec.func.value.id in prefixes):
                    continue
                route = dec.args[0].value if dec.args else ""
                perms, org, auth = [], False, False
                for call in [c for c in ast.walk(fn.args) if isinstance(c, ast.Call)]:
                    if getattr(call.func, "id", "") == "require":
                        org = True
                        perms += [Permission[a.attr].value for a in call.args if isinstance(a, ast.Attribute)]
                sensor_auth = any(isinstance(n, ast.Name) and n.id == "_sensor_auth" for n in ast.walk(fn.args))
                auth = any(isinstance(n, ast.Name) and n.id == "get_auth" for n in ast.walk(fn.args))
                limited = any(isinstance(c, ast.Call) and getattr(c.func, "id", "") == "rate_limit" for c in ast.walk(dec))
                access = ("`" + "`, `".join(perms) + "`") if perms else ("any organization member" if org else ("sensor bearer" if sensor_auth else ("signed in (no organization needed)" if auth else "public")))
                rows.append((prefixes[dec.func.value.id] + route, dec.func.attr.upper(), access + (" · rate-limited" if limited else "")))
    return sorted(rows, key=lambda r: (r[0], r[1]))


def table_endpoints():
    out = ["| Method | Path | Required access |", "|---|---|---|"]
    out += [f"| {m} | `{p}` | {a} |" for p, m, a in endpoints()]
    return "\n".join(out)


def table_roles():
    roles = list(Role)
    head = "| Permission | " + " | ".join(r.value for r in roles) + " |"
    out = [head, "|---|" + "---|" * len(roles)]
    for perm in Permission:
        out.append(f"| `{perm.value}` | " + " | ".join("✔" if perm in ROLE_PERMISSIONS[r] else "" for r in roles) + " |")
    return "\n".join(out)


def inject(file, marker, content):
    p = ROOT / "docs" / file
    text = p.read_text(encoding="utf-8")
    begin, end = f"<!-- BEGIN {marker} -->", f"<!-- END {marker} -->"
    a, b = text.index(begin) + len(begin), text.index(end)
    p.write_text(text[:a] + "\n" + content + "\n" + text[b:], encoding="utf-8", newline="\n")
    print(f"updated {file}: {marker}")


if __name__ == "__main__":
    inject("API.md", "ENDPOINTS", table_endpoints())
    inject("SECURITY.md", "ROLES", table_roles())
