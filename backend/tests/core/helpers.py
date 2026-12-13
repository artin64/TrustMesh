from __future__ import annotations

import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any

from app.core.chain import GENESIS_HASH, compute_event_hash


@dataclass
class Ev:
    id: Any
    chain_key: str
    seq: int
    event_type: str
    actor_user_id: Any
    organization_id: Any
    object_type: str
    object_id: Any
    payload: dict
    created_at: datetime
    prev_hash: str
    event_hash: str = ""


def make_chain(n: int, chain_key: str = "incident:test") -> list[Ev]:
    out: list[Ev] = []
    prev = GENESIS_HASH
    t0 = datetime(2026, 11, 17, 9, 0, 0, 123456, tzinfo=timezone.utc)
    for i in range(1, n + 1):
        ev = Ev(uuid.uuid4(), chain_key, i, "evidence.version_added", uuid.uuid4(), uuid.uuid4(),
                "evidence_version", uuid.uuid4(), {"sha256": "ab" * 32, "n": i}, t0 + timedelta(seconds=i), prev)
        ev.event_hash = compute_event_hash(
            id=ev.id, chain_key=ev.chain_key, seq=ev.seq, event_type=ev.event_type, actor_user_id=ev.actor_user_id,
            organization_id=ev.organization_id, object_type=ev.object_type, object_id=ev.object_id,
            payload=ev.payload, created_at=ev.created_at, prev_hash=ev.prev_hash)
        prev = ev.event_hash
        out.append(ev)
    return out


def rehash(events: list[Ev]) -> None:
    """What a sophisticated attacker with DB write access can do: recompute everything."""
    prev = GENESIS_HASH
    for ev in events:
        ev.prev_hash = prev
        ev.event_hash = compute_event_hash(
            id=ev.id, chain_key=ev.chain_key, seq=ev.seq, event_type=ev.event_type, actor_user_id=ev.actor_user_id,
            organization_id=ev.organization_id, object_type=ev.object_type, object_id=ev.object_id,
            payload=ev.payload, created_at=ev.created_at, prev_hash=ev.prev_hash)
        prev = ev.event_hash
