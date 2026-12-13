from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.rbac import Permission as P
from app.modules.auth.deps import get_auth, rate_limit, require
from app.modules.auth.service import AuthContext
from app.modules.memberships import service
from app.schemas import InviteIn, RoleChangeIn, TokenIn

members_router = APIRouter(prefix="/api/members", tags=["members"])
invitations_router = APIRouter(prefix="/api/invitations", tags=["invitations"])


def _member_out(m, u, ctx) -> dict:
    return {"id": m.id, "user_id": u.id, "email": u.email, "full_name": u.full_name, "role": m.role,
            "joined_at": m.created_at, "is_self": u.id == ctx.user.id}


def _invitation_out(inv) -> dict:
    return {"id": inv.id, "email": inv.email, "role": inv.role, "status": service.invitation_status(inv),
            "created_at": inv.created_at, "expires_at": inv.expires_at}


@members_router.get("")
def list_members(ctx: AuthContext = Depends(require(P.MEMBER_READ)), db: Session = Depends(get_db)):
    return {"items": [_member_out(m, u, ctx) for m, u in service.list_members(db, ctx.org_id)]}


@members_router.patch("/{membership_id}")
def change_role(membership_id: uuid.UUID, body: RoleChangeIn, ctx: AuthContext = Depends(require(P.MEMBER_MANAGE)),
                db: Session = Depends(get_db)):
    m = service.change_role(db, ctx, membership_id, body.role)
    return {"id": m.id, "role": m.role}


@members_router.delete("/{membership_id}", status_code=204)
def remove_member(membership_id: uuid.UUID, ctx: AuthContext = Depends(require(P.MEMBER_MANAGE)),
                  db: Session = Depends(get_db)):
    service.remove_member(db, ctx, membership_id)
    return Response(status_code=204)


@invitations_router.get("")
def list_invitations(ctx: AuthContext = Depends(require(P.INVITATION_MANAGE)), db: Session = Depends(get_db)):
    return {"items": [_invitation_out(i) for i in service.list_invitations(db, ctx.org_id)]}


@invitations_router.post("", status_code=201)
def create_invitation(body: InviteIn, ctx: AuthContext = Depends(require(P.INVITATION_MANAGE)),
                      db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    inv, link, emailed = service.create_invitation(db, settings, ctx, body.email, body.role)
    # The link is shown once to the inviter so it can be shared if e-mail delivery is not configured.
    return {**_invitation_out(inv), "accept_url": link, "email_sent": emailed}


@invitations_router.delete("/{invitation_id}", status_code=204)
def revoke_invitation(invitation_id: uuid.UUID, ctx: AuthContext = Depends(require(P.INVITATION_MANAGE)),
                      db: Session = Depends(get_db)):
    service.revoke_invitation(db, ctx, invitation_id)
    return Response(status_code=204)


@invitations_router.post("/preview", dependencies=[Depends(rate_limit("invite-preview", 20, 600))])
def preview(body: TokenIn, db: Session = Depends(get_db)):
    return service.preview_invitation(db, body.token)


@invitations_router.post("/accept", dependencies=[Depends(rate_limit("invite-accept", 20, 600))])
def accept(body: TokenIn, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db),
           settings: Settings = Depends(get_settings)):
    org = service.accept_invitation(db, settings, ctx, body.token)
    return {"organization": {"id": org.id, "name": org.name, "slug": org.slug}}


@invitations_router.post("/decline", status_code=204, dependencies=[Depends(rate_limit("invite-decline", 20, 600))])
def decline(body: TokenIn, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    service.decline_invitation(db, ctx, body.token)
    return Response(status_code=204)
