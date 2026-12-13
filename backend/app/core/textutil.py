"""Input normalisation helpers (server-side sanitisation)."""
from __future__ import annotations

import re
import unicodedata
from urllib.parse import quote

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def clean_text(value: str, *, multiline: bool = False) -> str:
    """NFC-normalise, drop control and bidi-override characters, trim.

    Length limits are enforced by the request schemas before this runs.
    """
    v = _CTRL.sub("", unicodedata.normalize("NFC", value))
    if multiline:
        return v.replace("\r\n", "\n").replace("\r", "\n").strip()
    return " ".join(v.split())


def safe_filename(name: str, max_len: int = 120) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    base = _CTRL.sub("", unicodedata.normalize("NFC", base))
    base = re.sub(r"[^\w.\- ()\[\]]", "_", base, flags=re.UNICODE).strip(" .")
    if not base:
        return "file"
    if len(base) > max_len:
        stem, dot, ext = base.rpartition(".")
        if dot and 0 < len(ext) <= 10:
            base = stem[: max_len - len(ext) - 1] + "." + ext
        else:
            base = base[:max_len]
    return base


def content_disposition(filename: str) -> str:
    fallback = filename.encode("ascii", "replace").decode("ascii").replace('"', "_").replace("?", "_")
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(filename, safe='')}"
