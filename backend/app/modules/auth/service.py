"""Authentication: registration, login with lock-out, server-side sessions, password reset."""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Optional

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import BadRequest, Conflict, Forbidden, NotFound, Unauthorized, Unprocessable
from app.core.passwords import burn_verification_time, hash_password, needs_rehash, verify_password
from app.core.rbac import ROLE_PERMISSIONS, Role
from app.core.tokens import csrf_token_for, generate_token, hash_token, password_problems
from app.models import Invitation, Membership, Organization, PasswordReset, User, UserSession
from app.modules.audit.service import record_audit
from app.modules.notifications.service import try_send_email

log = logging.getLogger("trustmesh.auth")


@dataclass
class AuthContext:
    user: User
    session: UserSession
    org_id: Optional[uuid.UUID]
    role: Optional[Role]
    csrf_token: str
    ip: Optional[str] = None


def _active_membership(db: Session, user_id: uuid.UUID, org_id: uuid.UUID) -> Optional[Membership]:
    return db.scalar(select(Membership).join(Organization, Organization.id == Membership.organization_id).where(
        Membership.user_id == user_id, Membership.organization_id == org_id,
        Membership.status == "active", Organization.status == "active"))


def _context(db: Session, settings: Settings, user: User, sess: UserSession, token: str, ip: Optional[str]) -> AuthContext:
    org_id, role = None, None
    if sess.active_organization_id:
        m = _active_membership(db, user.id, sess.active_organization_id)
        if m is not None:  # membership re-validated on EVERY request: removal takes effect immediately
            org_id, role = m.organization_id, Role(m.role)
    return AuthContext(user, sess, org_id, role, csrf_token_for(token, settings.secret_key.get_secret_value()), ip)


def register_user(db: Session, settings: Settings, *, email: str, full_name: str, password: str,
                  invitation_token: Optional[str], ip: Optional[str]) -> User:
    if invitation_token:
        inv = db.scalar(select(Invitation).where(Invitation.token_hash == hash_token(invitation_token),
                                                 Invitation.status == "pending"))
        if inv is None or inv.expires_at <= utcnow():
            raise NotFound("Invitation not found or no longer valid.", code="invitation_invalid")
        if inv.email != email:
            raise Forbidden("This invitation was issued to a different e-mail address.", code="invitation_email_mismatch")
    elif not settings.registration_open:
        raise Forbidden("Registration is by invitation only on this deployment.", code="registration_closed")
    problems = password_problems(password, email=email, full_name=full_name)
    if problems:
        raise Unprocessable("The password does not meet the policy.", code="weak_password", details=problems)
    if db.scalar(select(User.id).where(User.email == email)) is not None:
        raise Conflict("An account with this e-mail already exists.", code="email_taken")
    user = User(email=email, full_name=full_name, password_hash=hash_password(password))
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise Conflict("An account with this e-mail already exists.", code="email_taken")
    record_audit(db, org_id=None, actor_user_id=user.id, event_type="auth.user_registered",
                 object_type="user", object_id=user.id, ip=ip)
    db.commit()
    return user


def create_session(db: Session, settings: Settings, user: User, ip: Optional[str],
                   user_agent: Optional[str]) -> tuple[UserSession, str]:
    token = generate_token(32)  # a fresh token at every login: no session fixation
    org_ids = db.scalars(select(Membership.organization_id).join(
        Organization, Organization.id == Membership.organization_id).where(
        Membership.user_id == user.id, Membership.status == "active", Organization.status == "active")).all()
    sess = UserSession(user_id=user.id, token_hash=hash_token(token),
                       active_organization_id=org_ids[0] if len(org_ids) == 1 else None,
                       expires_at=utcnow() + timedelta(minutes=settings.session_ttl_minutes),
                       ip=(ip or "")[:64] or None, user_agent=(user_agent or "")[:256] or None)
    db.add(sess)
    db.flush()
    return sess, token


def authenticate(db: Session, settings: Settings, *, email: str, password: str, ip: Optional[str],
                 user_agent: Optional[str]) -> tuple[User, str, UserSession]:
    now = utcnow()
    generic = Unauthorized("Invalid credentials, or the account is temporarily locked.", code="invalid_credentials")
    user = db.scalar(select(User).where(User.email == email))
    if user is None or not user.is_active or (user.locked_until is not None and user.locked_until > now):
        burn_verification_time(password)  # same cost whether or not the account exists / is locked
        record_audit(db, org_id=None, actor_user_id=user.id if user else None, event_type="auth.login_rejected",
                     object_type="user", object_id=user.id if user else None, ip=ip,
                     payload={"reason": "unknown_inactive_or_locked"})
        db.commit()
        raise generic
    if not verify_password(user.password_hash, password):
        user.failed_login_count += 1
        reason = "bad_password"
        if user.failed_login_count >= settings.login_max_failures:
            user.locked_until = now + timedelta(minutes=settings.login_lock_minutes)
            user.failed_login_count = 0
            reason = "account_locked"
        record_audit(db, org_id=None, actor_user_id=user.id, event_type="auth.login_failed",
                     object_type="user", object_id=user.id, ip=ip, payload={"reason": reason})
        db.commit()
        raise generic
    user.failed_login_count, user.locked_until, user.last_login_at = 0, None, now
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    sess, token = create_session(db, settings, user, ip, user_agent)
    record_audit(db, org_id=sess.active_organization_id, actor_user_id=user.id, event_type="auth.login_succeeded",
                 object_type="session", object_id=sess.id, ip=ip)
    db.commit()
    return user, token, sess


def context_for_new_session(db: Session, settings: Settings, user: User, sess: UserSession, token: str,
                            ip: Optional[str]) -> AuthContext:
    return _context(db, settings, user, sess, token, ip)


def resolve_session(db: Session, settings: Settings, token: str, ip: Optional[str] = None) -> AuthContext:
    now = utcnow()
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if sess is None or sess.revoked_at is not None or sess.expires_at <= now:
        raise Unauthorized("Your session has expired. Please sign in again.", code="session_invalid")
    if now - sess.last_seen_at > timedelta(minutes=settings.session_idle_minutes):
        sess.revoked_at = now
        db.commit()
        raise Unauthorized("Your session timed out. Please sign in again.", code="session_idle_timeout")
    user = db.get(User, sess.user_id)
    if user is None or not user.is_active:
        raise Unauthorized("Your session has expired. Please sign in again.", code="session_invalid")
    if now - sess.last_seen_at > timedelta(seconds=60):
        sess.last_seen_at = now
        db.commit()
    return _context(db, settings, user, sess, token, ip)


def logout(db: Session, ctx: AuthContext) -> None:
    ctx.session.revoked_at = utcnow()
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="auth.logout",
                 object_type="session", object_id=ctx.session.id, ip=ctx.ip)
    db.commit()


def switch_organization(db: Session, ctx: AuthContext, org_id: uuid.UUID) -> None:
    membership = _active_membership(db, ctx.user.id, org_id)
    if membership is None:
        raise NotFound("Organization not found.")
    ctx.session.active_organization_id = org_id
    ctx.org_id, ctx.role = org_id, Role(membership.role)
    record_audit(db, org_id=org_id, actor_user_id=ctx.user.id, event_type="auth.organization_switched",
                 object_type="organization", object_id=org_id, ip=ctx.ip)
    db.commit()


def list_sessions(db: Session, user_id: uuid.UUID) -> list[UserSession]:
    return list(db.scalars(select(UserSession).where(
        UserSession.user_id == user_id, UserSession.revoked_at.is_(None), UserSession.expires_at > utcnow())
        .order_by(UserSession.last_seen_at.desc())).all())


def revoke_session(db: Session, ctx: AuthContext, session_id: uuid.UUID) -> None:
    sess = db.scalar(select(UserSession).where(UserSession.id == session_id, UserSession.user_id == ctx.user.id))
    if sess is None:
        raise NotFound("Session not found.")
    if sess.revoked_at is None:
        sess.revoked_at = utcnow()
        record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="auth.session_revoked",
                     object_type="session", object_id=sess.id, ip=ctx.ip)
    db.commit()


def _revoke_all(db: Session, user_id: uuid.UUID, *, except_session: Optional[uuid.UUID] = None) -> None:
    stmt = update(UserSession).where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
    if except_session is not None:
        stmt = stmt.where(UserSession.id != except_session)
    db.execute(stmt.values(revoked_at=utcnow()))


def request_password_reset(db: Session, settings: Settings, email: str, ip: Optional[str]) -> None:
    """Always behaves the same to the caller (no account enumeration)."""
    user = db.scalar(select(User).where(User.email == email, User.is_active.is_(True)))
    if user is None:
        return
    token = generate_token(32)
    db.add(PasswordReset(user_id=user.id, token_hash=hash_token(token), expires_at=utcnow() + timedelta(hours=1)))
    record_audit(db, org_id=None, actor_user_id=user.id, event_type="auth.password_reset_requested",
                 object_type="user", object_id=user.id, ip=ip)
    db.commit()
    link = f"{settings.public_base_url.rstrip('/')}/reset-password?token={token}"
    try_send_email(settings, user.email, "Reset your TrustMesh password",
                   f"A password reset was requested for your account.\n\nReset link (valid for 1 hour):\n{link}\n\n"
                   "If you did not request this, you can ignore this message.")


def confirm_password_reset(db: Session, token: str, new_password: str, ip: Optional[str]) -> None:
    now = utcnow()
    pr = db.scalar(select(PasswordReset).where(PasswordReset.token_hash == hash_token(token)))
    if pr is None or pr.used_at is not None or pr.expires_at <= now:
        raise BadRequest("The reset link is invalid or has expired.", code="invalid_reset_token")
    user = db.get(User, pr.user_id)
    problems = password_problems(new_password, email=user.email, full_name=user.full_name)
    if problems:
        raise Unprocessable("The password does not meet the policy.", code="weak_password", details=problems)
    user.password_hash, user.password_changed_at = hash_password(new_password), now
    user.failed_login_count, user.locked_until = 0, None
    user.email_verified_at = user.email_verified_at or now  # proved control of the mailbox
    db.execute(update(PasswordReset).where(PasswordReset.user_id == user.id, PasswordReset.used_at.is_(None)).values(used_at=now))
    _revoke_all(db, user.id)
    record_audit(db, org_id=None, actor_user_id=user.id, event_type="auth.password_reset_completed",
                 object_type="user", object_id=user.id, ip=ip)
    db.commit()


def change_password(db: Session, ctx: AuthContext, current: str, new: str) -> None:
    if not verify_password(ctx.user.password_hash, current):
        raise Forbidden("The current password is incorrect.", code="wrong_password")
    problems = password_problems(new, email=ctx.user.email, full_name=ctx.user.full_name)
    if problems:
        raise Unprocessable("The password does not meet the policy.", code="weak_password", details=problems)
    ctx.user.password_hash, ctx.user.password_changed_at = hash_password(new), utcnow()
    _revoke_all(db, ctx.user.id, except_session=ctx.session.id)
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="auth.password_changed",
                 object_type="user", object_id=ctx.user.id, ip=ctx.ip)
    db.commit()


def session_payload(db: Session, ctx: AuthContext) -> dict:
    rows = db.execute(select(Membership, Organization).join(Organization, Organization.id == Membership.organization_id)
                      .where(Membership.user_id == ctx.user.id, Membership.status == "active",
                             Organization.status == "active").order_by(Organization.name)).all()
    memberships = [{"organization_id": o.id, "organization_name": o.name, "slug": o.slug, "role": m.role}
                   for m, o in rows]
    active = next((m for m in memberships if m["organization_id"] == ctx.org_id), None)
    return {
        "user": {"id": ctx.user.id, "email": ctx.user.email, "full_name": ctx.user.full_name},
        "csrf_token": ctx.csrf_token,
        "active_organization": ({"id": active["organization_id"], "name": active["organization_name"],
                                 "slug": active["slug"], "role": active["role"]} if active else None),
        "memberships": memberships,
        "permissions": sorted(p.value for p in ROLE_PERMISSIONS[ctx.role]) if ctx.role else [],
    }
