"""Hash chaining for tamper *detection* (not physical immutability).

Every event stores the hash of the previous event in the same chain
(``prev_hash``) and its own hash (``event_hash``). Editing, deleting,
re-ordering or inserting a row inside the chain is detected by
:func:`verify_chain`. Truncating the *tail* of a chain is only detectable if
the head was anchored elsewhere (see ``anchors``), which is why TrustMesh
anchors chain checkpoints in the external registry.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from .canonical import canonical_json

GENESIS_HASH = "0" * 64
HASH_VERSION = 1


def format_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _s(value: Any) -> Optional[str]:
    return None if value is None else str(value)


def compute_event_hash(
    *,
    id: Any,
    chain_key: str,
    seq: int,
    event_type: str,
    actor_user_id: Any,
    organization_id: Any,
    object_type: str,
    object_id: Any,
    payload: Any,
    created_at: datetime,
    prev_hash: str,
) -> str:
    material = {
        "v": HASH_VERSION,
        "id": _s(id),
        "chain": chain_key,
        "seq": int(seq),
        "type": event_type,
        "actor": _s(actor_user_id),
        "org": _s(organization_id),
        "obj_type": object_type,
        "obj_id": _s(object_id),
        "payload": payload,
        "ts": format_timestamp(created_at),
        "prev": prev_hash,
    }
    return hashlib.sha256(canonical_json(material)).hexdigest()


def hash_of(event: Any) -> str:
    """Recompute the hash of any object exposing the chain attributes."""
    return compute_event_hash(
        id=event.id,
        chain_key=event.chain_key,
        seq=event.seq,
        event_type=event.event_type,
        actor_user_id=event.actor_user_id,
        organization_id=event.organization_id,
        object_type=event.object_type,
        object_id=event.object_id,
        payload=event.payload,
        created_at=event.created_at,
        prev_hash=event.prev_hash,
    )


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    checked: int
    head_seq: Optional[int]
    head_hash: Optional[str]
    error_code: Optional[str] = None
    error_seq: Optional[int] = None

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "checked": self.checked,
            "head_seq": self.head_seq,
            "head_hash": self.head_hash,
            "error_code": self.error_code,
            "error_seq": self.error_seq,
        }


def verify_chain(
    events: Iterable[Any], *, anchors: Iterable[tuple[int, str]] = ()
) -> ChainVerification:
    """Verify linkage, sequence continuity and every event hash.

    ``anchors`` are ``(seq, event_hash)`` pairs obtained from an independent
    source (the external registry). They detect tail truncation and wholesale
    re-computation of a chain.
    """
    prev_hash = GENESIS_HASH
    expected_seq = 1
    checked = 0
    head_seq: Optional[int] = None
    hashes: dict[int, str] = {}

    def fail(code: str, seq: Optional[int]) -> ChainVerification:
        return ChainVerification(False, checked, head_seq, prev_hash if checked else None, code, seq)

    for ev in sorted(events, key=lambda e: e.seq):
        if ev.seq != expected_seq:
            return fail("seq_gap" if ev.seq > expected_seq else "seq_duplicate", ev.seq)
        if ev.prev_hash != prev_hash:
            return fail("prev_hash_mismatch", ev.seq)
        if hash_of(ev) != ev.event_hash:
            return fail("event_hash_mismatch", ev.seq)
        prev_hash = ev.event_hash
        hashes[ev.seq] = ev.event_hash
        head_seq = ev.seq
        expected_seq += 1
        checked += 1

    for seq, anchored in anchors:
        if head_seq is None or seq > head_seq:
            return fail("chain_shorter_than_anchor", seq)
        if hashes.get(seq) != anchored:
            return fail("anchor_mismatch", seq)

    return ChainVerification(True, checked, head_seq, prev_hash if checked else None)
