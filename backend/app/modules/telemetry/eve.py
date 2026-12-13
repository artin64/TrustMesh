"""Strict, lossless parsing of Suricata EVE JSON records."""
from __future__ import annotations

import ipaddress
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from app.core.textutil import clean_text

MAX_EVENT_BYTES = 64 * 1024
MAX_BATCH_EVENTS = 100
_EVENT_TYPE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PROTO = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
MAX_JSON_NESTING = 64


class InvalidEveRecord(ValueError):
    """Input failed validation; messages intentionally never include source values."""


@dataclass(frozen=True)
class NormalizedEveRecord:
    raw_record: bytes
    source_digest: str
    event_type: str
    observed_at: datetime
    src_ip: Optional[str]
    src_port: Optional[int]
    dest_ip: Optional[str]
    dest_port: Optional[int]
    protocol: Optional[str]
    flow_id: Optional[str]
    signature: Optional[str]
    signature_id: Optional[int]
    category: Optional[str]
    engine_severity: Optional[int]
    source_ref: Optional[str]


def _strict_json(raw: bytes) -> Any:
    def reject_constant(_value: str) -> None:
        raise InvalidEveRecord("Non-standard JSON numbers are not allowed.")
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise InvalidEveRecord("Duplicate JSON object keys are not allowed.")
            result[key] = value
        return result
    def enforce_nesting_limit() -> None:
        depth = 0
        in_string = False
        escaped = False
        for byte in raw:
            if in_string:
                if escaped:
                    escaped = False
                elif byte == 0x5C:
                    escaped = True
                elif byte == 0x22:
                    in_string = False
            elif byte == 0x22:
                in_string = True
            elif byte in (0x7B, 0x5B):  # { [
                depth += 1
                if depth > MAX_JSON_NESTING:
                    raise InvalidEveRecord("JSON nesting exceeds the allowed limit.")
            elif byte in (0x7D, 0x5D):  # } ]
                depth -= 1
    try:
        enforce_nesting_limit()
        return json.loads(raw, parse_constant=reject_constant, object_pairs_hook=reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, InvalidEveRecord, RecursionError):
        raise InvalidEveRecord("Record is not valid strict UTF-8 JSON.") from None


def _optional_text(value: Any, maximum: int, field: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > maximum:
        raise InvalidEveRecord(f"{field} is invalid.")
    cleaned = clean_text(value)
    return cleaned or None


def _ip(value: Any, field: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 45:
        raise InvalidEveRecord(f"{field} is invalid.")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        raise InvalidEveRecord(f"{field} is invalid.") from None


def _integer(value: Any, *, field: str, low: int, high: int) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise InvalidEveRecord(f"{field} is invalid.")
    return value


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise InvalidEveRecord("timestamp is invalid.")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError:
        raise InvalidEveRecord("timestamp is invalid.") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidEveRecord("timestamp must include a timezone.")
    return parsed.astimezone(timezone.utc)


def normalize_eve_record(raw: bytes) -> NormalizedEveRecord:
    if not raw or len(raw) > MAX_EVENT_BYTES:
        raise InvalidEveRecord("Record size is outside the allowed range.")
    value = _strict_json(raw)
    if not isinstance(value, dict):
        raise InvalidEveRecord("Each EVE record must be a JSON object.")
    event_type = value.get("event_type")
    if not isinstance(event_type, str) or not _EVENT_TYPE.fullmatch(event_type):
        raise InvalidEveRecord("event_type is invalid.")
    timestamp = _timestamp(value.get("timestamp"))
    src_port = _integer(value.get("src_port"), field="src_port", low=0, high=65535)
    dest_port = _integer(value.get("dest_port"), field="dest_port", low=0, high=65535)
    flow_id = _integer(value.get("flow_id"), field="flow_id", low=0, high=18_446_744_073_709_551_615)
    protocol = _optional_text(value.get("proto"), 32, "proto")
    if protocol is not None and not _PROTO.fullmatch(protocol):
        raise InvalidEveRecord("proto is invalid.")

    alert = value.get("alert")
    if alert is not None and not isinstance(alert, dict):
        raise InvalidEveRecord("alert is invalid.")
    alert = alert or {}
    fileinfo = value.get("fileinfo")
    if fileinfo is not None and not isinstance(fileinfo, dict):
        raise InvalidEveRecord("fileinfo is invalid.")
    fileinfo = fileinfo or {}

    return NormalizedEveRecord(
        raw_record=raw,
        source_digest=hashlib.sha256(raw).hexdigest(),
        event_type=event_type.lower(),
        observed_at=timestamp,
        src_ip=_ip(value.get("src_ip"), "src_ip"),
        src_port=src_port,
        dest_ip=_ip(value.get("dest_ip"), "dest_ip"),
        dest_port=dest_port,
        protocol=protocol,
        flow_id=str(flow_id) if flow_id is not None else None,
        signature=_optional_text(alert.get("signature"), 512, "alert.signature"),
        signature_id=_integer(alert.get("signature_id"), field="alert.signature_id", low=0, high=4_294_967_295),
        category=_optional_text(alert.get("category"), 256, "alert.category"),
        engine_severity=_integer(alert.get("severity"), field="alert.severity", low=1, high=255),
        source_ref=_optional_text(fileinfo.get("filename"), 512, "fileinfo.filename"),
    )


def split_eve_body(raw: bytes, content_type: str) -> list[bytes]:
    """Split one JSON object or NDJSON while preserving each record's exact bytes.

    For NDJSON, LF is the record delimiter and is not part of the EVE record digest.
    A CR in CRLF remains in the raw record and is preserved in evidence.
    """
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type == "application/json":
        rows = [raw]
    elif media_type in {"application/x-ndjson", "application/ndjson"}:
        rows = [line for line in raw.split(b"\n") if line.strip()]
    else:
        raise InvalidEveRecord("Use application/json or application/x-ndjson.")
    if not rows or len(rows) > MAX_BATCH_EVENTS:
        raise InvalidEveRecord("The batch must contain between 1 and 100 records.")
    return rows
