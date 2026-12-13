from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.rbac import Permission as P
from app.modules.auth.deps import require
from app.modules.auth.service import AuthContext
from app.modules.audit.service import record_audit
from app.modules.registry import service

router = APIRouter(prefix="/api", tags=["registry"])


@router.get("/integration/status")
def integration_status(ctx: AuthContext = Depends(require(P.INTEGRATION_READ)), db: Session = Depends(get_db),
                       settings: Settings = Depends(get_settings)):
    return service.integration_status(db, settings, ctx.org_id)


@router.get("/registry/records")
def list_records(status: Optional[str] = Query(None, pattern=r"^[a-z_]{3,16}$"), page: int = Query(1, ge=1),
                 page_size: int = Query(25, ge=1, le=100), ctx: AuthContext = Depends(require(P.REGISTRY_READ)),
                 db: Session = Depends(get_db)):
    rows, total = service.list_records(db, ctx.org_id, status, page, page_size)
    return {"items": [service.record_out(r) for r in rows], "total": total, "page": page, "page_size": page_size}


@router.post("/registry/records/{record_id}/retry")
def retry(record_id: uuid.UUID, ctx: AuthContext = Depends(require(P.REGISTRY_MANAGE)), db: Session = Depends(get_db)):
    rec = service.retry_now(db, ctx.org_id, record_id)
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="registry.retry_requested",
                 object_type="registry_record", object_id=rec.id, ip=ctx.ip)
    db.commit()
    return service.record_out(rec)
