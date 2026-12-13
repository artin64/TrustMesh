"""Members and invitations. Invitation tokens are random, stored only as SHA-256, single-use and
expire after 7 days; accepting requires being signed in as the invited e-mail address."""
from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Optional

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import Conflict, Forbidden, NotFound
from app.core.rbac import Role, can_assign_role, can_manage_member
from app.core.tokens import generate_token, hash_token
from app.models import Invitation, Membership, Organization, User, UserSession
from app.modules.audit.service import record_audit
from app.modules.auth.service import AuthContext
from app.modules.notifications.service import notify, try_send_email

INVITE_TTL = timedelta(days=7)
INVALID = "Invitation not found or no longer valid."


def list_members(db: Session, org_id: uuid.UUID):
    return db.execute(select(Membership, User).join(User, User.id == Membership.user_id).where(
        Membership.organization_id == org_id, Membership.status == "active").order_by(User.full_name)).all()


def _owner_count(db: Session, org_id: uuid.UUID) -> int:
    return db.scalar(select(func.count()).select_from(Membership).where(
        Membership.organization_id == org_id, Membership.status == "active", Membership.role == Role.OWNER.value)) or 0


def _member(db: Session, org_id: uuid.UUID, membership_id: uuid.UUID) -> Membership:
    m = db.scalar(select(Membership).where(Membership.id == membership_id, Membership.organization_id == org_id,
                                           Membership.status == "active"))
    if m is None:
        raise NotFound("Member not found.")
    return m


def change_role(db: Session, ctx: AuthContext, membership_id: uuid.UUID, new_role: Role) -> Membership:
    m = _member(db, ctx.org_id, membership_id)
    if not (can_manage_member(ctx.role, m.role) and can_assign_role(ctx.role, new_role)):
        raise Forbidden("You cannot change this member to that role.", code="role_not_assignable")
    if m.role == Role.OWNER.value and new_role is not Role.OWNER and _owner_count(db, ctx.org_id) <= 1:
        raise Conflict("An organization must keep at least one owner.", code="last_owner")
    old, m.role = m.role, new_role.value
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="member.role_changed",
                 object_type="membership", object_id=m.id, ip=ctx.ip,
                 payload={"member_user_id": m.user_id, "from": old, "to": new_role.value})
    db.commit()
    return m


def remove_member(db: Session, ctx: AuthContext, membership_id: uuid.UUID) -> None:
    m = _member(db, ctx.org_id, membership_id)
    if not can_manage_member(ctx.role, m.role):
        raise Forbidden("You cannot remove this member.", code="role_not_assignable")
    if m.role == Role.OWNER.value and _owner_count(db, ctx.org_id) <= 1:
        raise Conflict("An organization must keep at least one owner.", code="last_owner")
    m.status = "removed"
    db.execute(update(UserSession).where(UserSession.user_id == m.user_id,
                                         UserSession.active_organization_id == m.organization_id)
               .values(active_organization_id=None))
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="member.removed",
                 object_type="membership", object_id=m.id, ip=ctx.ip, payload={"member_user_id": m.user_id})
    db.commit()


def create_invitation(db: Session, settings: Settings, ctx: AuthContext, email: str, role: Role):
    if not can_assign_role(ctx.role, role):
        raise Forbidden("You cannot invite someone with this role.", code="role_not_assignable")
    now = utcnow()
    if db.scalar(select(Membership.id).join(User, User.id == Membership.user_id).where(
            Membership.organization_id == ctx.org_id, Membership.status == "active", User.email == email)):
        raise Conflict("This person is already a member.", code="already_member")
    if db.scalar(select(Invitation.id).where(Invitation.organization_id == ctx.org_id, Invitation.email == email,
                                             Invitation.status == "pending", Invitation.expires_at > now)):
        raise Conflict("A pending invitation already exists for this e-mail address.", code="invitation_exists")
    token = generate_token(32)
    inv = Invitation(organization_id=ctx.org_id, email=email, role=role.value, token_hash=hash_token(token),
                     invited_by_user_id=ctx.user.id, expires_at=now + INVITE_TTL)
    db.add(inv)
    db.flush()
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="invitation.created",
                 object_type="invitation", object_id=inv.id, ip=ctx.ip, payload={"role": role.value})
    db.commit()
    org = db.get(Organization, ctx.org_id)
    link = f"{settings.public_base_url.rstrip('/')}/invitations/accept?token={token}"
    emailed = try_send_email(settings, email, f"You are invited to join {org.name} on TrustMesh",
                             f"You have been invited to join {org.name} as {role.value}.\n\nAccept or decline:\n{link}\n\n"
                             "The invitation expires in 7 days. Sign in (or register) with this e-mail address to accept.")
    return inv, link, emailed


def invitation_status(inv: Invitation) -> str:
    return "expired" if inv.status == "pending" and inv.expires_at <= utcnow() else inv.status


def list_invitations(db: Session, org_id: uuid.UUID) -> list[Invitation]:
    return list(db.scalars(select(Invitation).where(Invitation.organization_id == org_id)
                           .order_by(Invitation.created_at.desc()).limit(200)).all())


def revoke_invitation(db: Session, ctx: AuthContext, invitation_id: uuid.UUID) -> None:
    inv = db.scalar(select(Invitation).where(Invitation.id == invitation_id, Invitation.organization_id == ctx.org_id,
                                             Invitation.status == "pending"))
    if inv is None:
        raise NotFound("Invitation not found.")
    inv.status, inv.responded_at = "revoked", utcnow()
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="invitation.revoked",
                 object_type="invitation", object_id=inv.id, ip=ctx.ip)
    db.commit()


def _pending(db: Session, token: str) -> Invitation:
    inv = db.scalar(select(Invitation).where(Invitation.token_hash == hash_token(token), Invitation.status == "pending"))
    if inv is None or inv.expires_at <= utcnow():
        raise NotFound(INVALID, code="invitation_invalid")
    return inv


def _mask(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:2]}***@{domain}"


def preview_invitation(db: Session, token: str) -> dict:
    inv = _pending(db, token)
    org = db.get(Organization, inv.organization_id)
    return {"organization_name": org.name, "role": inv.role, "email_hint": _mask(inv.email), "expires_at": inv.expires_at}


def accept_invitation(db: Session, settings: Settings, ctx: AuthContext, token: str) -> Organization:
    inv = _pending(db, token)
    if inv.email != ctx.user.email:
        raise NotFound(INVALID, code="invitation_invalid")  # indistinguishable from a bad token
    inviter = db.scalar(select(Membership).where(Membership.user_id == inv.invited_by_user_id,
                                                 Membership.organization_id == inv.organization_id,
                                                 Membership.status == "active"))
    if inviter is None or not can_assign_role(inviter.role, inv.role):
        inv.status, inv.responded_at = "revoked", utcnow()  # the inviter lost the right to grant this role
        db.commit()
        raise NotFound(INVALID, code="invitation_invalid")
    now = utcnow()
    existing = db.scalar(select(Membership).where(Membership.organization_id == inv.organization_id,
                                                  Membership.user_id == ctx.user.id))
    if existing is not None:
        existing.role, existing.status = inv.role, "active"
    else:
        db.add(Membership(organization_id=inv.organization_id, user_id=ctx.user.id, role=inv.role,
                          invited_by_user_id=inv.invited_by_user_id))
    inv.status, inv.responded_at, inv.accepted_by_user_id = "accepted", now, ctx.user.id
    ctx.user.email_verified_at = ctx.user.email_verified_at or now  # the token proved mailbox control
    if ctx.session.active_organization_id is None:
        ctx.session.active_organization_id = inv.organization_id
        ctx.org_id, ctx.role = inv.organization_id, Role(inv.role)
    record_audit(db, org_id=inv.organization_id, actor_user_id=ctx.user.id, event_type="invitation.accepted",
                 object_type="invitation", object_id=inv.id, ip=ctx.ip, payload={"role": inv.role})
    notify(db, settings, [inv.invited_by_user_id], org_id=inv.organization_id, kind="invitation.accepted",
           title=f"{ctx.user.full_name} accepted your invitation", object_type="invitation", object_id=inv.id)
    db.commit()
    return db.get(Organization, inv.organization_id)


def decline_invitation(db: Session, ctx: AuthContext, token: str) -> None:
    inv = _pending(db, token)
    if inv.email != ctx.user.email:
        raise NotFound(INVALID, code="invitation_invalid")
    inv.status, inv.responded_at = "declined", utcnow()
    record_audit(db, org_id=inv.organization_id, actor_user_id=ctx.user.id, event_type="invitation.declined",
                 object_type="invitation", object_id=inv.id, ip=ctx.ip)
    db.commit()
