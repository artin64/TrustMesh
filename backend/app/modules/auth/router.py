from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.modules.auth import service
from app.modules.auth.deps import client_ip, get_auth, rate_limit
from app.modules.auth.service import AuthContext
from app.schemas import (ChangePasswordIn, LoginIn, PasswordResetConfirmIn, PasswordResetRequestIn, RegisterIn, SwitchOrgIn)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _set_cookie(response: Response, settings: Settings, token: str) -> None:
    response.set_cookie(settings.session_cookie_name, token, max_age=settings.session_ttl_minutes * 60, path="/",
                        httponly=True, secure=settings.session_cookie_secure, samesite=settings.session_cookie_samesite)


@router.post("/register", status_code=201, dependencies=[Depends(rate_limit("register", 10, 600))])
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    user = service.register_user(db, settings, email=body.email, full_name=body.full_name, password=body.password,
                                 invitation_token=body.invitation_token, ip=client_ip(request))
    return {"user": {"id": user.id, "email": user.email, "full_name": user.full_name}}


@router.post("/login", dependencies=[Depends(rate_limit("login", 10, 60))])
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db),
          settings: Settings = Depends(get_settings)):
    user, token, sess = service.authenticate(db, settings, email=body.email, password=body.password,
                                             ip=client_ip(request), user_agent=request.headers.get("user-agent"))
    _set_cookie(response, settings, token)
    ctx = service.context_for_new_session(db, settings, user, sess, token, client_ip(request))
    return service.session_payload(db, ctx)


@router.get("/me")
def me(ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return service.session_payload(db, ctx)


@router.post("/logout", status_code=204)
def logout(ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    service.logout(db, ctx)
    response = Response(status_code=204)
    response.delete_cookie(settings.session_cookie_name, path="/")
    return response


@router.post("/switch-organization")
def switch_organization(body: SwitchOrgIn, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    service.switch_organization(db, ctx, body.organization_id)
    return service.session_payload(db, ctx)


@router.get("/sessions")
def sessions(ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return {"items": [{"id": s.id, "created_at": s.created_at, "last_seen_at": s.last_seen_at, "ip": s.ip,
                       "user_agent": s.user_agent, "current": s.id == ctx.session.id}
                      for s in service.list_sessions(db, ctx.user.id)]}


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_session(session_id: uuid.UUID, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    service.revoke_session(db, ctx, session_id)
    return Response(status_code=204)


@router.post("/password-reset/request", status_code=202, dependencies=[Depends(rate_limit("pwreset", 5, 600))])
def password_reset_request(body: PasswordResetRequestIn, request: Request, db: Session = Depends(get_db),
                           settings: Settings = Depends(get_settings)):
    service.request_password_reset(db, settings, body.email, client_ip(request))
    return {"status": "If the account exists, a reset link has been sent."}


@router.post("/password-reset/confirm", status_code=204, dependencies=[Depends(rate_limit("pwreset-confirm", 10, 600))])
def password_reset_confirm(body: PasswordResetConfirmIn, request: Request, db: Session = Depends(get_db)):
    service.confirm_password_reset(db, body.token, body.new_password, client_ip(request))
    return Response(status_code=204)


@router.post("/change-password", status_code=204, dependencies=[Depends(rate_limit("pwchange", 10, 600))])
def change_password(body: ChangePasswordIn, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    service.change_password(db, ctx, body.current_password, body.new_password)
    return Response(status_code=204)
