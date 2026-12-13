from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.rbac import Permission as P
from app.modules.auth.deps import get_registry_client, require
from app.modules.auth.service import AuthContext
from app.modules.incidents import service
from app.schemas import IncidentCreateIn, IncidentUpdateIn, TransitionIn

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


def _one(db: Session, ctx: AuthContext, inc) -> dict:
    names = service.org_names(db, {inc.reporting_organization_id, inc.notified_organization_id})
    return service.incident_out(inc, ctx.org_id, names)


@router.get("")
def list_incidents(role: Optional[str] = Query(None, pattern=r"^(reported|received)$"),
                   status: Optional[str] = Query(None, pattern=r"^[a-z_]{3,16}$"),
                   q: Optional[str] = Query(None, max_length=100), page: int = Query(1, ge=1),
                   page_size: int = Query(25, ge=1, le=100), ctx: AuthContext = Depends(require(P.INCIDENT_READ)),
                   db: Session = Depends(get_db)):
    rows, total = service.list_incidents(db, ctx, role=role, status=status, q=q, page=page, page_size=page_size)
    names = service.org_names(db, {r.reporting_organization_id for r in rows} | {r.notified_organization_id for r in rows})
    return {"items": [service.incident_out(r, ctx.org_id, names) for r in rows], "total": total, "page": page,
            "page_size": page_size}


@router.post("", status_code=201)
def create_incident(body: IncidentCreateIn, ctx: AuthContext = Depends(require(P.INCIDENT_WRITE)), db: Session = Depends(get_db)):
    return _one(db, ctx, service.create_incident(db, ctx, body))


@router.get("/{incident_id}")
def get_incident(incident_id: uuid.UUID, ctx: AuthContext = Depends(require(P.INCIDENT_READ)), db: Session = Depends(get_db)):
    inc, _ = service.get_visible(db, ctx.org_id, incident_id)
    return {**_one(db, ctx, inc), "stats": service.incident_stats(db, inc, ctx.org_id)}


@router.patch("/{incident_id}")
def update_incident(incident_id: uuid.UUID, body: IncidentUpdateIn,
                    ctx: AuthContext = Depends(require(P.INCIDENT_WRITE)), db: Session = Depends(get_db)):
    return _one(db, ctx, service.update_incident(db, ctx, incident_id, body))


@router.post("/{incident_id}/report")
def report(incident_id: uuid.UUID, ctx: AuthContext = Depends(require(P.INCIDENT_TRANSITION)),
           db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    return _one(db, ctx, service.report_incident(db, settings, ctx, incident_id))


@router.post("/{incident_id}/transition")
def transition(incident_id: uuid.UUID, body: TransitionIn, ctx: AuthContext = Depends(require(P.INCIDENT_TRANSITION)),
               db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    return _one(db, ctx, service.transition_incident(db, settings, ctx, incident_id, body.to_status, body.comment))


@router.get("/{incident_id}/timeline")
def timeline(incident_id: uuid.UUID, ctx: AuthContext = Depends(require(P.INCIDENT_READ)), db: Session = Depends(get_db)):
    return service.timeline(db, ctx, incident_id)


@router.get("/{incident_id}/verify-chain")
def verify_chain(incident_id: uuid.UUID, deep: bool = Query(False), ctx: AuthContext = Depends(require(P.INCIDENT_READ)),
                 db: Session = Depends(get_db), client=Depends(get_registry_client)):
    return service.verify_chain(db, ctx, client, incident_id, deep)
