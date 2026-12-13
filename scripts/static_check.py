"""Static checker for the backend (needs no third-party packages).

Catches the error classes that matter most when code cannot be executed:
  1. syntax errors
  2. first-party imports that do not resolve (module missing / name not defined there)
  3. undefined names (typos, missing imports) incl. names used in annotations
  4. calls to first-party functions with wrong arity / unknown keywords
  5. attribute access on first-party modules that do not exist
  6. ORM model constructors called with unknown columns
It is NOT a type checker. Run:  python scripts/static_check.py
"""
from __future__ import annotations

import ast
import builtins
import pathlib
import sys
from dataclasses import dataclass, field

ROOT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1] / "backend"
APP = ROOT / "app"
BUILTINS = set(dir(builtins)) | {"__file__", "__name__", "__doc__"}
problems: list[str] = []


def report(path, node, msg):
    problems.append(f"{path.relative_to(ROOT)}:{getattr(node, 'lineno', '?')}: {msg}")


@dataclass
class Sig:
    positional: list
    required: set
    kwonly: list
    kwonly_required: set
    vararg: bool
    kwarg: bool


def make_sig(fn: ast.FunctionDef, skip_first=False) -> Sig:
    a = fn.args
    pos = [x.arg for x in a.posonlyargs + a.args]
    if skip_first and pos:
        pos = pos[1:]
    ndef = len(a.defaults)
    required = set(pos[: len(pos) - ndef]) if ndef else set(pos)
    kwonly = [x.arg for x in a.kwonlyargs]
    kwreq = {x.arg for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is None}
    return Sig(pos, required, kwonly, kwreq, a.vararg is not None, a.kwarg is not None)


@dataclass
class Mod:
    name: str
    path: pathlib.Path
    tree: ast.Module
    funcs: dict = field(default_factory=dict)
    classes: dict = field(default_factory=dict)
    names: set = field(default_factory=set)
    imports: dict = field(default_factory=dict)  # local name -> ("module", modname) | ("symbol", modname, orig)


def modname(path):
    parts = list(path.relative_to(ROOT).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


mods: dict[str, Mod] = {}
for p in sorted(APP.rglob("*.py")):
    try:
        mods[modname(p)] = Mod(modname(p), p, ast.parse(p.read_text(), filename=str(p)))
    except SyntaxError as exc:
        problems.append(f"{p.relative_to(ROOT)}:{exc.lineno}: SYNTAX ERROR {exc.msg}")


def toplevel_stmts(body):
    for s in body:
        yield s
        if isinstance(s, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
            for sub in ("body", "orelse", "finalbody"):
                yield from toplevel_stmts(getattr(s, sub, []) or [])
            for h in getattr(s, "handlers", []):
                yield from toplevel_stmts(h.body)


for m in mods.values():
    for s in toplevel_stmts(m.tree.body):
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            m.funcs[s.name] = make_sig(s)
            m.names.add(s.name)
        elif isinstance(s, ast.ClassDef):
            m.classes[s.name] = s
            m.names.add(s.name)
        elif isinstance(s, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.For)):
            for n in ast.walk(s.target if isinstance(s, (ast.AnnAssign, ast.AugAssign, ast.For)) else ast.Tuple(elts=s.targets, ctx=ast.Store())):
                if isinstance(n, ast.Name):
                    m.names.add(n.id)
        elif isinstance(s, ast.Import):
            for a in s.names:
                local = (a.asname or a.name).split(".")[0]
                m.names.add(local)
                if a.name in mods:
                    m.imports[local] = ("module", a.name)
        elif isinstance(s, ast.ImportFrom):
            base = s.module or ""
            if s.level:
                pkg = m.name.split(".") if m.path.name == "__init__.py" else m.name.split(".")[:-1]
                base = ".".join(pkg[: len(pkg) - (s.level - 1)] + ([s.module] if s.module else []))
            for a in s.names:
                local = a.asname or a.name
                m.names.add(local)
                if f"{base}.{a.name}" in mods:
                    m.imports[local] = ("module", f"{base}.{a.name}")
                elif base in mods:
                    m.imports[local] = ("symbol", base, a.name)

# ---- 2. import resolution
for m in mods.values():
    for s in ast.walk(m.tree):
        if isinstance(s, ast.ImportFrom) and (s.module or "").startswith("app") and not s.level:
            if s.module not in mods:
                report(m.path, s, f"import of missing module {s.module}")
                continue
            target = mods[s.module]
            for a in s.names:
                if a.name != "*" and a.name not in target.names and f"{s.module}.{a.name}" not in mods:
                    report(m.path, s, f"'{a.name}' is not defined in {s.module}")
        if isinstance(s, ast.Import):
            for a in s.names:
                if a.name.startswith("app") and a.name not in mods:
                    report(m.path, s, f"import of missing module {a.name}")


def local_names(fn) -> set:
    names = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            names.add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
        elif isinstance(n, ast.Import):
            names.update((a.asname or a.name).split(".")[0] for a in n.names)
        elif isinstance(n, ast.ImportFrom):
            names.update(a.asname or a.name for a in n.names)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            names.add(n.name)
        elif isinstance(n, ast.arg):
            names.add(n.arg)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            names.update(n.names)
    return names


def check_call(m: Mod, call: ast.Call, sig: Sig, label: str):
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return
    n = len(call.args)
    if n > len(sig.positional) and not sig.vararg:
        report(m.path, call, f"{label}: {n} positional args given, accepts {len(sig.positional)}")
        return
    kws = [k.arg for k in call.keywords]
    free = set(sig.positional[n:]) | set(sig.kwonly)
    for k in kws:
        if k not in free and not sig.kwarg:
            report(m.path, call, f"{label}: unexpected keyword '{k}'")
    for r in sig.required:
        if sig.positional.index(r) >= n and r not in kws:
            report(m.path, call, f"{label}: missing required argument '{r}'")
    for r in sig.kwonly_required:
        if r not in kws:
            report(m.path, call, f"{label}: missing required keyword '{r}'")


def model_columns(cls: ast.ClassDef) -> set:
    cols = set()
    for b in cls.body:
        if isinstance(b, ast.AnnAssign) and isinstance(b.target, ast.Name):
            cols.add(b.target.id)
    return cols


models = mods.get("app.models")
for m in mods.values():
    module_level = m.names | BUILTINS
    parent = {}
    for node in ast.walk(m.tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    module_stores = {n.id for n in ast.walk(m.tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    cache: dict = {}
    functions = [n for n in ast.walk(m.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for n in ast.walk(m.tree):
        if not (isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)) or n.id in module_level:
            continue
        visible, cur, inside_function = set(), parent.get(n), False
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                inside_function = True
                visible |= cache.setdefault(cur, local_names(cur))
            cur = parent.get(cur)
        if n.id in visible or (not inside_function and n.id in module_stores):
            continue
        report(m.path, n, f"undefined name '{n.id}'")
    # calls
    for fn in functions + [m.tree]:
        loc = local_names(fn) if not isinstance(fn, ast.Module) else set()
        for call in [c for c in ast.walk(fn) if isinstance(c, ast.Call)]:
            f = call.func
            if isinstance(f, ast.Name) and f.id not in loc:
                imp = m.imports.get(f.id)
                if f.id in m.funcs and f.id not in loc:
                    check_call(m, call, m.funcs[f.id], f"{f.id}()")
                elif imp and imp[0] == "symbol":
                    tgt = mods[imp[1]]
                    if imp[2] in tgt.funcs:
                        check_call(m, call, tgt.funcs[imp[2]], f"{imp[2]}()")
                    elif imp[1] == "app.models" and imp[2] in models.classes:
                        cols = model_columns(models.classes[imp[2]])
                        for b in models.classes[imp[2]].bases:
                            if isinstance(b, ast.Name) and b.id in models.classes:
                                cols |= model_columns(models.classes[b.id])
                        for k in call.keywords:
                            if k.arg and k.arg not in cols:
                                report(m.path, call, f"{imp[2]}(...) has no column '{k.arg}'")
            elif isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id not in loc:
                imp = m.imports.get(f.value.id)
                if imp and imp[0] == "module":
                    tgt = mods[imp[1]]
                    if f.attr in tgt.funcs:
                        check_call(m, call, tgt.funcs[f.attr], f"{f.value.id}.{f.attr}()")
                    elif f.attr not in tgt.names and f"{imp[1]}.{f.attr}" not in mods:
                        report(m.path, call, f"module {imp[1]} has no attribute '{f.attr}'")

print(f"checked {len(mods)} modules")
problems = list(dict.fromkeys(problems))
if problems:
    print(f"{len(problems)} PROBLEM(S):")
    print("\n".join(problems))
    sys.exit(1)
print("OK: no syntax errors, unresolved imports, undefined names, bad call signatures or unknown model columns")
