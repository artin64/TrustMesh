"""Background worker: submits queued registrations to the registry and sends pending e-mails.

Run as its own process (``python -m app.worker``). It is deliberately single-threaded and
sequential: the open-source registry does not accept concurrent registrations.
"""
from __future__ import annotations

import logging
import signal
import threading
import time

from app.core.config import get_settings
from app.core.db import get_session_factory
from app.core.logging_setup import configure_logging
from app.integrations.compellio import CompellioClient
from app.modules.notifications.service import dispatch_pending_emails
from app.modules.registry.service import policy_from_settings, process_due

log = logging.getLogger("trustmesh.worker")


def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    policy = policy_from_settings(settings)
    cfg = settings.compellio_config()
    problems = ["not_configured"] if cfg is None else cfg.problems()
    client = CompellioClient(cfg) if cfg is not None and not problems else None
    if client is None:
        log.warning("registry integration is not usable (%s): registrations stay queued, nothing is simulated", ",".join(problems))
    last_warning = 0.0
    log.info("worker started (poll %.1fs)", settings.registry_poll_seconds)
    while not stop.is_set():
        try:
            with get_session_factory()() as db:
                if client is not None:
                    process_due(db, client, policy, stuck_seconds=settings.registry_stuck_seconds)
                elif time.monotonic() - last_warning > 300:
                    log.warning("registry integration not configured; queued registrations are waiting")
                    last_warning = time.monotonic()
                dispatch_pending_emails(db, settings)
        except Exception:  # noqa: BLE001 - keep the worker alive; the failure is logged
            log.exception("worker iteration failed")
        stop.wait(settings.registry_poll_seconds)
    log.info("worker stopped")


if __name__ == "__main__":
    main()
