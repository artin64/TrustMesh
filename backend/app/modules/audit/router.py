from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.rbac import Permission as P
from app.models import AuditLog, User
from app.modules.audit.service import org_chain_key, verify_audit_chain
from app.modules.auth.deps import require
from app.modules.auth.service import AuthContext

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("/logs")
def logs(event_type: Optional[str] = Query(None, max_length=64, pattern=r"^[a-z_.]+$"), page: int = Query(1, ge=1),
         page_size: int = Query(50, ge=1, le=200), ctx: AuthContext = Depends(require(P.AUDIT_READ)),
         db: Session = Depends(get_db)):
    cond = [AuditLog.chain_key == org_chain_key(ctx.org_id)]
    if event_type:
        cond.append(AuditLog.event_type == event_type)
    total = db.scalar(select(func.count()).select_from(AuditLog).where(*cond)) or 0
    rows = db.scalars(select(AuditLog).where(*cond).order_by(AuditLog.seq.desc())
                      .offset((page - 1) * page_size).limit(page_size)).all()
    users = {u.id: u.full_name for u in db.scalars(select(User).where(
        User.id.in_({r.actor_user_id for r in rows if r.actor_user_id}))).all()} if rows else {}
    return {"items": [{"id": r.id, "seq": r.seq, "event_type": r.event_type, "actor_user_id": r.actor_user_id,
                       "actor_name": users.get(r.actor_user_id), "object_type": r.object_type, "object_id": r.object_id,
                       "payload": r.payload, "created_at": r.created_at, "prev_hash": r.prev_hash,
                       "event_hash": r.event_hash} for r in rows],
            "total": total, "page": page, "page_size": page_size}


@router.get("/verify")
def verify(ctx: AuthContext = Depends(require(P.AUDIT_READ)), db: Session = Depends(get_db)):
    return verify_audit_chain(db, ctx.org_id).as_dict()
