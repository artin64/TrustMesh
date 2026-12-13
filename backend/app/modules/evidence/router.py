from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.rbac import Permission as P
from app.core.storage import Storage
from app.core.textutil import clean_text, content_disposition
from app.modules.auth.deps import get_storage, hit_limit, require
from app.modules.auth.service import AuthContext
from app.modules.evidence import service

router = APIRouter(prefix="/api", tags=["evidence"])


@router.get("/evidence")
def list_evidence(incident_id: Optional[uuid.UUID] = Query(None), q: Optional[str] = Query(None, max_length=100),
                  page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100),
                  ctx: AuthContext = Depends(require(P.EVIDENCE_READ)), db: Session = Depends(get_db)):
    items, total = service.list_all(db, ctx, incident_id=incident_id, q=q, page=page, page_size=page_size)
    return {"items": items, "total": total, "page": page, "page_size": page_size}


@router.get("/incidents/{incident_id}/evidence")
def incident_evidence(incident_id: uuid.UUID, ctx: AuthContext = Depends(require(P.EVIDENCE_READ)), db: Session = Depends(get_db)):
    return {"items": service.list_for_incident(db, ctx, incident_id)}


@router.post("/incidents/{incident_id}/evidence", status_code=201)
def upload(incident_id: uuid.UUID, file: UploadFile = File(...), title: str = Form(..., min_length=3, max_length=200),
           description: str = Form("", max_length=5000), evidence_id: Optional[uuid.UUID] = Form(None),
           ctx: AuthContext = Depends(require(P.EVIDENCE_UPLOAD)), db: Session = Depends(get_db),
           settings: Settings = Depends(get_settings), storage: Storage = Depends(get_storage)):
    hit_limit(settings, f"upload:{ctx.user.id}", 30, 60)
    return service.upload_evidence(db, settings, storage, ctx, incident_id, read=file.file.read,
                                   filename=file.filename or "unnamed", title=clean_text(title),
                                   description=clean_text(description, multiline=True), evidence_id=evidence_id)


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: uuid.UUID, ctx: AuthContext = Depends(require(P.EVIDENCE_READ)), db: Session = Depends(get_db)):
    return service.get_evidence(db, ctx, evidence_id)


@router.post("/evidence/{evidence_id}/share")
def share(evidence_id: uuid.UUID, ctx: AuthContext = Depends(require(P.EVIDENCE_SHARE)), db: Session = Depends(get_db),
          settings: Settings = Depends(get_settings)):
    return service.share_evidence(db, settings, ctx, evidence_id)


@router.get("/evidence/{evidence_id}/versions/{version_id}/download")
def download(evidence_id: uuid.UUID, version_id: uuid.UUID, ctx: AuthContext = Depends(require(P.EVIDENCE_DOWNLOAD)),
             db: Session = Depends(get_db), storage: Storage = Depends(get_storage)):
    version, path = service.open_version(db, storage, ctx, evidence_id, version_id)
    return FileResponse(path, media_type=version.mime_type, headers={
        "Content-Disposition": content_disposition(version.original_filename),
        "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})
