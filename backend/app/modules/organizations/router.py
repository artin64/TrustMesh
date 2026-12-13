from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.rbac import Permission as P
from app.modules.auth.deps import get_auth, hit_limit, rate_limit, require
from app.modules.auth.service import AuthContext
from app.modules.organizations import service
from app.schemas import OrgCreateIn, OrgUpdateIn

router = APIRouter(prefix="/api/organizations", tags=["organizations"])


def _out(org, role=None) -> dict:
    out = {"id": org.id, "name": org.name, "slug": org.slug, "created_at": org.created_at}
    if role:
        out["role"] = role
    return out


@router.post("", status_code=201, dependencies=[Depends(rate_limit("org-create", 5, 3600))])
def create_organization(body: OrgCreateIn, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db),
                        settings: Settings = Depends(get_settings)):
    return _out(service.create_organization(db, settings, ctx, body.name, body.slug), "owner")


@router.get("/current")
def current(ctx: AuthContext = Depends(require()), db: Session = Depends(get_db)):
    return _out(service.get_current(db, ctx), ctx.role.value)


@router.patch("/current")
def rename(body: OrgUpdateIn, ctx: AuthContext = Depends(require(P.ORG_UPDATE)), db: Session = Depends(get_db)):
    return _out(service.update_organization(db, ctx, body.name), ctx.role.value)


@router.get("/lookup")
def lookup(slug: str = Query(..., min_length=3, max_length=63), ctx: AuthContext = Depends(require()),
           db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    hit_limit(settings, f"org-lookup:{ctx.user.id}", 30, 60)
    org = service.lookup_by_slug(db, slug, exclude=ctx.org_id)
    return {"id": org.id, "name": org.name, "slug": org.slug}
