from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.rbac import Permission as P
from app.modules.auth.deps import require
from app.modules.auth.service import AuthContext
from app.modules.dashboard import service

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("")
def dashboard(ctx: AuthContext = Depends(require(P.INCIDENT_READ)), db: Session = Depends(get_db),
              settings: Settings = Depends(get_settings)):
    return service.build(db, ctx, settings)
