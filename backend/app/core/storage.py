"""Private evidence storage on the local filesystem (never served statically).

Files get random 128-bit names with no extension; the original file name lives
only in the database. Writes land in ``tmp/`` first and are moved into place
atomically, so a crash never leaves a half-written evidence file.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import BinaryIO

_KEY = re.compile(r"^[0-9a-f]{32}$")
_SID = re.compile(r"S-1-(?:[0-9]+-)+[0-9]+")


def _current_user_sid() -> str:
    """Return the current Windows token SID without relying on account names."""
    result = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"],
        check=True, capture_output=True, text=True,
    )
    match = _SID.search(result.stdout)
    if match is None:
        raise RuntimeError("Could not determine the current Windows user SID")
    return match.group(0)


def _set_private_windows_acl(path: Path) -> None:
    """Protect storage paths from inherited access by other local users."""
    inheritable = "(OI)(CI)F"
    subprocess.run(
        [
            "icacls", str(path), "/inheritance:r",
            "/grant:r", f"*{_current_user_sid()}:{inheritable}",
            "/grant", f"*S-1-5-18:{inheritable}",  # Local System
            "/grant", f"*S-1-5-32-544:{inheritable}",  # local Administrators
        ],
        check=True, capture_output=True, text=True,
    )


class Storage:
    def __init__(self, root: Path | str):
        self.root = Path(root).resolve()
        self.evidence_dir = self.root / "evidence"
        self.tmp_dir = self.root / "tmp"
        for d in (self.evidence_dir, self.tmp_dir):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
            if os.name == "nt":
                _set_private_windows_acl(d)

    def open_temp(self) -> tuple[Path, BinaryIO]:
        fd, name = tempfile.mkstemp(dir=self.tmp_dir, prefix="up-")  # created 0600
        return Path(name), os.fdopen(fd, "wb")

    def discard_temp(self, path: Path) -> None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass

    def commit(self, tmp_path: Path) -> str:
        key = uuid.uuid4().hex
        dest = self.path_for(key)
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "nt":
            _set_private_windows_acl(dest.parent)
        os.replace(tmp_path, dest)
        if os.name != "nt":
            os.chmod(dest, 0o600)
        return key

    def path_for(self, key: str) -> Path:
        if not _KEY.match(key or ""):
            raise ValueError("invalid storage key")
        path = (self.evidence_dir / key[:2] / key).resolve()
        if self.evidence_dir not in path.parents:
            raise ValueError("storage path escapes the storage root")
        return path

    def exists(self, key: str) -> bool:
        return self.path_for(key).is_file()

    def delete(self, key: str) -> None:
        try:
            self.path_for(key).unlink()
        except FileNotFoundError:
            pass
