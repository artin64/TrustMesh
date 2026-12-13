"""In-app notifications and e-mail delivery (SMTP or console for development)."""
from __future__ import annotations

import logging
import smtplib
import ssl
import uuid
from email.message import EmailMessage
from typing import Iterable, Optional

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import NotFound
from app.core.rbac import Role
from app.models import Membership, NotificationEvent, User

log = logging.getLogger("trustmesh.notifications")
NOTIFY_ROLES = {Role.OWNER, Role.SECURITY_ADMIN, Role.SECURITY_ANALYST}


def org_recipients(db: Session, org_id: uuid.UUID, roles: Iterable[Role] = NOTIFY_ROLES) -> list[uuid.UUID]:
    return list(db.scalars(select(Membership.user_id).where(
        Membership.organization_id == org_id, Membership.status == "active",
        Membership.role.in_([r.value for r in roles]))).all())


def notify(db: Session, settings: Settings, user_ids: Iterable[uuid.UUID], *, org_id: Optional[uuid.UUID], kind: str,
           title: str, body: str = "", object_type: Optional[str] = None, object_id: Optional[uuid.UUID] = None,
           exclude_user_id: Optional[uuid.UUID] = None, email: bool = False) -> int:
    wants_email = email and settings.email_backend != "disabled"
    count = 0
    for uid in set(user_ids):
        if uid == exclude_user_id:
            continue
        db.add(NotificationEvent(recipient_user_id=uid, organization_id=org_id, kind=kind, title=title[:200],
                                 body=body, object_type=object_type,
                                 object_id=str(object_id) if object_id else None,
                                 email_status="pending" if wants_email else "not_requested"))
        count += 1
    return count


def list_notifications(db: Session, user_id: uuid.UUID, *, unread_only: bool = False, limit: int = 50):
    stmt = select(NotificationEvent).where(NotificationEvent.recipient_user_id == user_id)
    if unread_only:
        stmt = stmt.where(NotificationEvent.read_at.is_(None))
    return list(db.scalars(stmt.order_by(NotificationEvent.created_at.desc()).limit(limit)).all())


def unread_count(db: Session, user_id: uuid.UUID) -> int:
    return db.scalar(select(func.count()).select_from(NotificationEvent).where(
        NotificationEvent.recipient_user_id == user_id, NotificationEvent.read_at.is_(None))) or 0


def mark_read(db: Session, user_id: uuid.UUID, notification_id: uuid.UUID) -> None:
    row = db.scalar(select(NotificationEvent).where(NotificationEvent.id == notification_id,
                                                    NotificationEvent.recipient_user_id == user_id))
    if row is None:
        raise NotFound("Notification not found.")
    if row.read_at is None:
        row.read_at = utcnow()
    db.commit()


def mark_all_read(db: Session, user_id: uuid.UUID) -> None:
    db.execute(update(NotificationEvent).where(NotificationEvent.recipient_user_id == user_id,
                                               NotificationEvent.read_at.is_(None)).values(read_at=utcnow()))
    db.commit()


def send_email(settings: Settings, to: str, subject: str, body: str) -> None:
    """Raises on SMTP failure; callers on the request path wrap it (see try_send_email)."""
    if settings.email_backend == "disabled":
        return
    if settings.email_backend == "console":
        log.info("EMAIL (console backend) to=%s subject=%s\n%s", to, subject, body)
        return
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = settings.smtp_from, to, subject
    msg.set_content(body)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
        if settings.smtp_starttls:
            smtp.starttls(context=ssl.create_default_context())
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password.get_secret_value())
        smtp.send_message(msg)


def try_send_email(settings: Settings, to: str, subject: str, body: str) -> bool:
    try:
        send_email(settings, to, subject, body)
        return True
    except Exception as exc:  # noqa: BLE001 - delivery failures must never break business flows
        log.warning("email delivery failed: %s", type(exc).__name__)
        return False


def dispatch_pending_emails(db: Session, settings: Settings, limit: int = 50) -> int:
    rows = db.scalars(select(NotificationEvent).where(NotificationEvent.email_status == "pending")
                      .order_by(NotificationEvent.created_at).limit(limit)).all()
    sent = 0
    for row in rows:
        user = db.get(User, row.recipient_user_id)
        if user is not None and try_send_email(settings, user.email, f"[TrustMesh] {row.title}",
                                               f"{row.body}\n\nOpen TrustMesh: {settings.public_base_url}"):
            row.email_status = "sent"
            sent += 1
        else:
            row.email_status, row.email_error = "failed", "delivery_failed"
    db.commit()
    return sent
