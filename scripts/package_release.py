"""Create a dated, secret-free TrustMesh release ZIP with the built frontend."""
from __future__ import annotations

import argparse
import hashlib
import os
import tempfile
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT.parents[2] / "outputs"
EXCLUDED_DIRS = {
    ".git", ".venv", "node_modules", "dist", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".tools-temp", "playwright-report", "test-results", "coverage", "data", "backups", "demo-output", "tmp",
}
SECRET_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".ppk", ".ed25519", ".secret"}


def excluded(path: Path, relative: Path) -> bool:
    frontend_build = relative.parts[:2] == ("frontend", "dist")
    if any(part in (EXCLUDED_DIRS - {"dist"}) for part in relative.parts[:-1]):
        return True
    if "dist" in relative.parts[:-1] and not frontend_build:
        return True
    name = path.name.lower()
    if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
        return True
    if path.suffix.lower() in SECRET_SUFFIXES or path.suffix.lower() in {".sqlite", ".sqlite3", ".db", ".log"}:
        return True
    if path.suffix == ".pyc" or name in {".ds_store", "thumbs.db"}:
        return True
    return False


def build(output_dir: Path) -> tuple[Path, Path, str, int]:
    output_dir.mkdir(parents=True, exist_ok=True)
    date_tag = date.today().isoformat()
    archive_path = output_dir / f"TRUSTMESH-final-{date_tag}.zip"
    checksum_path = archive_path.with_suffix(archive_path.suffix + ".sha256")
    handle, temp_name = tempfile.mkstemp(prefix="trustmesh-release-", suffix=".tmp", dir=output_dir)
    os.close(handle)
    temp_path = Path(temp_name)
    entries = 0
    try:
        with zipfile.ZipFile(temp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=8) as archive:
            for current, dirs, files in os.walk(ROOT, followlinks=False):
                current_path = Path(current)
                relative_dir = current_path.relative_to(ROOT)
                dirs[:] = [name for name in dirs
                           if (name not in EXCLUDED_DIRS or (relative_dir == Path("frontend") and name == "dist"))
                           and not (current_path / name).is_symlink()]
                for name in sorted(files):
                    path = current_path / name
                    relative = path.relative_to(ROOT)
                    if path.is_symlink() or excluded(path, relative):
                        continue
                    archive.write(path, Path("TRUSTMESH") / relative)
                    entries += 1
        with zipfile.ZipFile(temp_path, "r") as archive:
            corrupt = archive.testzip()
            names = archive.namelist()
            forbidden = [name for name in names if Path(name).name == ".env"
                         or Path(name).suffix.lower() in SECRET_SUFFIXES]
            missing_build = "TRUSTMESH/frontend/dist/index.html" not in names
            if corrupt or forbidden or missing_build:
                raise RuntimeError(f"archive validation failed: corrupt={corrupt!r}, forbidden={forbidden[:3]!r}, missing_frontend_build={missing_build}")
        digest = hashlib.sha256(temp_path.read_bytes()).hexdigest()
        temp_path.replace(archive_path)
        checksum_path.write_text(f"{digest}  {archive_path.name}\n", encoding="ascii", newline="\n")
        return archive_path, checksum_path, digest, entries
    finally:
        temp_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    archive, checksum, digest, entries = build(args.output_dir.expanduser().resolve())
    print(f"archive: {archive}")
    print(f"files: {entries}")
    print(f"sha256: {digest}")
    print(f"checksum: {checksum}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
