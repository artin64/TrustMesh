"""Retry policy for the registration outbox."""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable, Optional

from .errors import RegistryError


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 8
    base_seconds: float = 30.0
    max_seconds: float = 3600.0
    jitter: float = 0.2

    def delay_seconds(self, attempt: int, retry_after: Optional[float] = None,
                      rnd: Callable[[], float] = random.random) -> float:
        """``attempt`` = number of attempts already made (>= 1). Exponential, jittered, capped."""
        exp = min(self.max_seconds, self.base_seconds * (2 ** max(attempt - 1, 0)))
        delay = exp + exp * self.jitter * (rnd() * 2 - 1)
        delay = max(0.0, min(self.max_seconds, delay))
        if retry_after is not None:
            delay = max(delay, min(float(retry_after), self.max_seconds))
        return delay

    def should_retry(self, error: RegistryError, attempts_made: int) -> bool:
        return error.retryable and attempts_made < self.max_attempts
