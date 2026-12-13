"""Incident status state machine. Illegal transitions are rejected."""
from __future__ import annotations

from enum import Enum


class IncidentStatus(str, Enum):
    DRAFT = "draft"
    REPORTED = "reported"
    NOTIFIED = "notified"
    ACKNOWLEDGED = "acknowledged"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    CLOSED = "closed"


class Side(str, Enum):
    REPORTER = "reporter"
    RECIPIENT = "recipient"
    SYSTEM = "system"


class InvalidTransition(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


S = IncidentStatus
_ALLOWED: dict[tuple[S, S], frozenset[Side]] = {
    (S.DRAFT, S.REPORTED): frozenset({Side.REPORTER}),
    (S.REPORTED, S.NOTIFIED): frozenset({Side.SYSTEM}),
    (S.NOTIFIED, S.ACKNOWLEDGED): frozenset({Side.RECIPIENT, Side.SYSTEM}),
    (S.ACKNOWLEDGED, S.IN_PROGRESS): frozenset({Side.REPORTER, Side.RECIPIENT}),
    (S.IN_PROGRESS, S.RESOLVED): frozenset({Side.REPORTER, Side.RECIPIENT}),
    (S.RESOLVED, S.IN_PROGRESS): frozenset({Side.REPORTER}),
    (S.RESOLVED, S.CLOSED): frozenset({Side.REPORTER}),
}
# Transitions a user may request through the generic endpoint. The others only
# happen as the consequence of a dedicated action (report / acknowledge).
MANUAL_TRANSITIONS = frozenset({
    (S.ACKNOWLEDGED, S.IN_PROGRESS), (S.IN_PROGRESS, S.RESOLVED),
    (S.RESOLVED, S.IN_PROGRESS), (S.RESOLVED, S.CLOSED),
})


def validate_transition(current: S | str, target: S | str, side: Side, *, manual: bool = False) -> None:
    current, target = S(current), S(target)
    allowed_sides = _ALLOWED.get((current, target))
    if allowed_sides is None:
        raise InvalidTransition(f"Transition {current.value} -> {target.value} is not allowed.")
    if manual and (current, target) not in MANUAL_TRANSITIONS:
        raise InvalidTransition(f"Transition {current.value} -> {target.value} happens only through its dedicated action.")
    if side not in allowed_sides:
        raise InvalidTransition(f"The {side.value} organization cannot perform {current.value} -> {target.value}.")


def manual_targets(current: S | str, side: Side) -> list[str]:
    current = S(current)
    return [t.value for (c, t), sides in _ALLOWED.items()
            if c is current and (c, t) in MANUAL_TRANSITIONS and side in sides]
