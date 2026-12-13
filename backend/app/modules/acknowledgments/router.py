from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.rbac import Permission as P
from app.modules.acknowledgments import service
from app.modules.auth.deps import require
from app.modules.auth.service import AuthContext
from app.schemas import AckIn

router = APIRouter(prefix="/api", tags=["acknowledgments"])


@router.post("/incidents/{incident_id}/acknowledgments", status_code=201)
def create(incident_id: uuid.UUID, body: AckIn, ctx: AuthContext = Depends(require(P.ACK_CREATE)),
           db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    return service.create_acknowledgment(db, settings, ctx, incident_id, body)


@router.get("/acknowledgments/pending")
def pending(ctx: AuthContext = Depends(require(P.ACK_READ)), db: Session = Depends(get_db)):
    return service.list_pending(db, ctx)


@router.get("/acknowledgments")
def history(page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100),
            incident_id: Optional[uuid.UUID] = Query(None),
            ctx: AuthContext = Depends(require(P.ACK_READ)), db: Session = Depends(get_db)):
    items, total = service.list_history(db, ctx, page, page_size, incident_id)
    return {"items": items, "total": total, "page": page, "page_size": page_size}
