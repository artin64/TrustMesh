from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, UploadFile
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.rbac import Permission as P
from app.modules.auth.deps import get_registry_client, hit_limit, require
from app.modules.auth.service import AuthContext
from app.modules.verification import service

router = APIRouter(prefix="/api/verification", tags=["verification"])


@router.post("")
def verify(file: UploadFile = File(...), evidence_id: uuid.UUID = Form(...), version_id: Optional[uuid.UUID] = Form(None),
           ctx: AuthContext = Depends(require(P.EVIDENCE_VERIFY)), db: Session = Depends(get_db),
           settings: Settings = Depends(get_settings), client=Depends(get_registry_client)):
    hit_limit(settings, f"verify:{ctx.user.id}", 60, 60)
    return service.verify_document(db, settings, ctx, client, evidence_id=evidence_id, version_id=version_id,
                                   read=file.file.read)
