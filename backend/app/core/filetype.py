"""Content-based file type detection with a strict allow-list.

The client-supplied Content-Type is never trusted. The declared extension must
agree with what the bytes actually are, and the stored type is whatever this
module detects.
"""
from __future__ import annotations

import codecs
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

ALL_KINDS = frozenset({"pdf", "png", "jpeg", "text", "docx", "xlsx", "pptx", "pcap", "pcapng"})

_EXT_TO_KIND = {
    "pdf": "pdf", "png": "png", "jpg": "jpeg", "jpeg": "jpeg",
    "docx": "docx", "xlsx": "xlsx", "pptx": "pptx", "pcap": "pcap", "pcapng": "pcapng",
    "txt": "text", "log": "text", "csv": "text", "json": "text", "eml": "text",
}
_MIME = {
    "pdf": "application/pdf",
    "png": "image/png",
    "jpeg": "image/jpeg",
    "text": "text/plain",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "pcap": "application/vnd.tcpdump.pcap",
    "pcapng": "application/octet-stream",
}
_PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
MAX_ZIP_ENTRIES = 10_000


class UnsupportedFileType(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class DetectedType:
    kind: str
    mime: str
    extension: str


def parse_allowed(value: str) -> frozenset[str]:
    kinds = frozenset(x.strip().lower() for x in value.split(",") if x.strip())
    unknown = kinds - ALL_KINDS
    if unknown:
        raise ValueError(f"unknown upload type(s): {', '.join(sorted(unknown))}")
    return kinds


def _extension(filename: str) -> str:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _zip_entry_count(path: Path) -> Optional[int]:
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            fh.seek(max(0, size - 65557))
            tail = fh.read()
    except OSError:
        return None
    i = tail.rfind(b"PK\x05\x06")
    if i < 0 or len(tail) < i + 22:
        return None
    return int.from_bytes(tail[i + 10 : i + 12], "little")


def _sniff_ooxml(path: Optional[Path]) -> Optional[str]:
    if path is None:
        return None
    count = _zip_entry_count(path)
    if count is None or count > MAX_ZIP_ENTRIES:
        return None
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
    except (zipfile.BadZipFile, OSError):
        return None
    if "[Content_Types].xml" not in names:
        return None
    if "word/document.xml" in names:
        return "docx"
    if "xl/workbook.xml" in names:
        return "xlsx"
    if "ppt/presentation.xml" in names:
        return "pptx"
    return None


def _looks_like_text(head: bytes) -> bool:
    if not head or b"\x00" in head:
        return False
    try:
        decoded = codecs.getincrementaldecoder("utf-8")("strict").decode(head, final=False)
    except UnicodeDecodeError:
        return False
    control = sum(1 for ch in decoded if ord(ch) < 32 and ch not in "\t\n\r\f")
    return control * 100 <= max(len(decoded), 1)


def sniff(head: bytes, path: Optional[Path] = None) -> Optional[str]:
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head[:4] in _PCAP_MAGICS:
        return "pcap"
    if head[:4] == b"\x0a\x0d\x0d\x0a":
        return "pcapng"
    if head.startswith(b"PK\x03\x04"):
        return _sniff_ooxml(path)
    if head[:2] == b"MZ" or head.startswith(b"\x7fELF") or head.startswith(b"#!"):
        return None
    if _looks_like_text(head):
        return "text"
    return None


def detect_file_type(
    head: bytes, path: Optional[Path], filename: str, allowed: Iterable[str]
) -> DetectedType:
    ext = _extension(filename)
    declared = _EXT_TO_KIND.get(ext)
    if declared is None:
        raise UnsupportedFileType("extension_not_allowed", "File extension is not allowed.")
    actual = sniff(head, path)
    if actual is None:
        raise UnsupportedFileType("unrecognised_content", "File content is not a recognised, allowed format.")
    if actual != declared:
        raise UnsupportedFileType("extension_mismatch", "File extension does not match the file content.")
    if actual not in set(allowed):
        raise UnsupportedFileType("type_not_allowed", "This file type is not enabled on this deployment.")
    return DetectedType(actual, _MIME[actual], ext)
