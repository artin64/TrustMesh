"""RFC 8785 JSON Canonicalization Scheme and strict JSON parsing."""
from __future__ import annotations

import json
import math
from typing import Any

import rfc8785

_MAX_SAFE_INTEGER = 9_007_199_254_740_991


def _check(value: Any, path: str = "$", seen: set[int] | None = None) -> None:
    """Reject Python-only values and cycles before passing data to JCS."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INTEGER:
            raise ValueError(f"integer outside the interoperable JSON range at {path}")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"non-finite number at {path}")
        return
    if seen is None:
        seen = set()
    if isinstance(value, (list, tuple, dict)):
        identity = id(value)
        if identity in seen:
            raise ValueError(f"cyclic value at {path}")
        seen.add(identity)
        try:
            if isinstance(value, (list, tuple)):
                for i, item in enumerate(value):
                    _check(item, f"{path}[{i}]", seen)
            else:
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise ValueError(f"non-string key at {path}")
                    _check(item, f"{path}.{key}", seen)
        finally:
            seen.remove(identity)
        return
    raise ValueError(f"unsupported type {type(value).__name__} at {path}")


def canonical_json(value: Any) -> bytes:
    """Return RFC 8785 canonical UTF-8 bytes for a JSON-compatible value."""
    _check(value)
    try:
        return rfc8785.dumps(value)
    except (rfc8785.CanonicalizationError, TypeError, OverflowError) as exc:
        raise ValueError("value cannot be represented as canonical JSON") from exc


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _parse_integer(value: str) -> int:
    number = int(value)
    if abs(number) > _MAX_SAFE_INTEGER:
        raise ValueError("JSON integer is outside the interoperable range")
    return number


def _parse_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON number is outside the finite binary64 range")
    return number


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON number: {value}")


def strict_json_loads(raw: str | bytes) -> Any:
    """Parse interoperable JSON, rejecting duplicate keys and invalid numbers."""
    return json.loads(
        raw,
        object_pairs_hook=_unique_object,
        parse_int=_parse_integer,
        parse_float=_parse_float,
        parse_constant=_reject_constant,
    )
