from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.modules.auth.deps import get_auth
from app.modules.auth.service import AuthContext
from app.modules.notifications import service

router = APIRouter(prefix="/api/notifications", tags=["notifications"])


@router.get("")
def list_notifications(unread: bool = Query(False), ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    rows = service.list_notifications(db, ctx.user.id, unread_only=unread)
    return {"items": [{"id": n.id, "kind": n.kind, "title": n.title, "body": n.body, "object_type": n.object_type,
                       "object_id": n.object_id, "created_at": n.created_at, "read_at": n.read_at} for n in rows],
            "unread_count": service.unread_count(db, ctx.user.id)}


@router.post("/read-all", status_code=204)
def read_all(ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    service.mark_all_read(db, ctx.user.id)
    return Response(status_code=204)


@router.post("/{notification_id}/read", status_code=204)
def read_one(notification_id: uuid.UUID, ctx: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    service.mark_read(db, ctx.user.id, notification_id)
    return Response(status_code=204)
