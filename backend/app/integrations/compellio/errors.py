"""Error model of the registry integration.

``Delivery`` records what we know about the fate of a request, which decides
whether a retry can create a duplicate registration:

* NOT_DELIVERED - provably never reached the registry (safe to retry)
* AMBIGUOUS     - may have been processed (retry can duplicate)
* REJECTED      - the registry answered and refused / answered unreadably
"""
from __future__ import annotations

from enum import Enum
from typing import Optional


class Delivery(str, Enum):
    NOT_DELIVERED = "not_delivered"
    AMBIGUOUS = "ambiguous"
    REJECTED = "rejected"


class RegistryError(Exception):
    def __init__(self, code: str, message: str, *, delivery: Optional[Delivery] = None,
                 status: Optional[int] = None, retry_after: Optional[float] = None,
                 retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.delivery = delivery
        self.status = status
        self.retry_after = retry_after
        self.retryable = retryable

    def __repr__(self) -> str:
        return f"RegistryError(code={self.code!r}, status={self.status!r}, delivery={self.delivery!r})"
