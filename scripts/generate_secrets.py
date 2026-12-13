#!/usr/bin/env python3
"""Create a private .env from .env.example without overwriting an existing file."""
from __future__ import annotations

import os
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile

_SID = re.compile(r"S-1-(?:[0-9]+-)+[0-9]+")


def _secure_file(path: pathlib.Path) -> str:
    """Restrict the file before writing secrets; return a human-readable method."""
    if os.name != "nt":
        path.chmod(0o600)
        return "mode 600"

    who = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"],
        check=True, capture_output=True, text=True,
    )
    match = _SID.search(who.stdout)
    if match is None:
        raise RuntimeError("Could not determine the current Windows user SID")
    subprocess.run(
        [
            "icacls", str(path), "/inheritance:r",
            "/grant:r", f"*{match.group(0)}:F",
            "/grant", "*S-1-5-18:F",       # Local System
            "/grant", "*S-1-5-32-544:F",   # local Administrators
        ],
        check=True, capture_output=True, text=True,
    )
    return "restricted Windows ACL"


def generate(target: pathlib.Path, template: pathlib.Path) -> str:
    if target.exists():
        raise FileExistsError(f"{target} already exists; refusing to overwrite it.")

    lines = []
    for line in template.read_text(encoding="utf-8").splitlines():
        if line.startswith("POSTGRES_PASSWORD="):
            line = f"POSTGRES_PASSWORD={secrets.token_hex(24)}"
        elif line.startswith("SECRET_KEY="):
            line = f"SECRET_KEY={secrets.token_urlsafe(48)}"
        lines.append(line)
    content = "\n".join(lines) + "\n"

    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    temp = pathlib.Path(temp_name)
    fd_open = True
    try:
        security = _secure_file(temp)
        stream = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        fd_open = False
        with stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        # Windows rename is atomic and fails if the destination appeared in the
        # meantime; POSIX hard-link creation provides the same no-overwrite rule.
        if os.name == "nt":
            os.rename(temp, target)
        else:
            os.link(temp, target)
        return security
    finally:
        if fd_open:
            os.close(fd)
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    target = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else root / ".env"
    try:
        security = generate(target, root / ".env.example")
    except FileExistsError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"wrote {target} ({security}) with new random secrets")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
