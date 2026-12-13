from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Path, Query
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.rbac import Permission as P
from app.core.storage import Storage
from app.integrations.compellio import CompellioClient
from app.modules.auth.deps import get_registry_client, get_storage, hit_limit, require
from app.modules.auth.service import AuthContext
from app.modules.capsules import service
from app.schemas import EvidenceCapsuleCreateIn, EvidenceCapsuleItemIn

router = APIRouter(prefix="/api", tags=["evidence-capsules"])


@router.post("/incidents/{incident_id}/capsules", status_code=201)
def create(incident_id: uuid.UUID, body: EvidenceCapsuleCreateIn,
           ctx: AuthContext = Depends(require(P.INCIDENT_WRITE)), db: Session = Depends(get_db),
           settings: Settings = Depends(get_settings)):
    hit_limit(settings, f"capsule-write:{ctx.user.id}", 60, 60)
    return service.create_capsule(db, ctx, incident_id, body)


@router.get("/incidents/{incident_id}/capsules")
def list_for_incident(incident_id: uuid.UUID, page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100),
                      ctx: AuthContext = Depends(require(P.INCIDENT_READ)), db: Session = Depends(get_db)):
    return service.list_capsules(db, ctx, incident_id, page=page, page_size=page_size)


@router.get("/capsules/{capsule_id}")
def get(capsule_id: uuid.UUID, ctx: AuthContext = Depends(require(P.EVIDENCE_READ)), db: Session = Depends(get_db)):
    return service.get_capsule(db, ctx, capsule_id)


@router.post("/capsules/{capsule_id}/draft")
def start_draft(capsule_id: uuid.UUID, ctx: AuthContext = Depends(require(P.INCIDENT_WRITE)),
                db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    hit_limit(settings, f"capsule-write:{ctx.user.id}", 60, 60)
    return service.start_next_draft(db, ctx, capsule_id)


@router.post("/capsules/{capsule_id}/items")
def add_item(capsule_id: uuid.UUID, body: EvidenceCapsuleItemIn,
             ctx: AuthContext = Depends(require(P.INCIDENT_WRITE)), db: Session = Depends(get_db),
             settings: Settings = Depends(get_settings)):
    hit_limit(settings, f"capsule-write:{ctx.user.id}", 60, 60)
    return service.add_item(db, ctx, capsule_id, body.evidence_version_id)


@router.delete("/capsules/{capsule_id}/items/{evidence_version_id}")
def remove_item(capsule_id: uuid.UUID, evidence_version_id: uuid.UUID,
                ctx: AuthContext = Depends(require(P.INCIDENT_WRITE)), db: Session = Depends(get_db),
                settings: Settings = Depends(get_settings)):
    hit_limit(settings, f"capsule-write:{ctx.user.id}", 60, 60)
    return service.remove_item(db, ctx, capsule_id, evidence_version_id)


@router.post("/capsules/{capsule_id}/seal")
def seal(capsule_id: uuid.UUID, ctx: AuthContext = Depends(require(P.INCIDENT_WRITE, P.REGISTRY_MANAGE)),
         db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    hit_limit(settings, f"capsule-write:{ctx.user.id}", 30, 60)
    return service.seal_capsule(db, ctx, capsule_id)


@router.get("/capsules/{capsule_id}/versions/{version_number}")
def version(capsule_id: uuid.UUID, version_number: int = Path(..., ge=1),
            ctx: AuthContext = Depends(require(P.EVIDENCE_READ)), db: Session = Depends(get_db)):
    return service.get_version(db, ctx, capsule_id, version_number)


@router.get("/capsules/{capsule_id}/versions/{version_number}/proof/{evidence_version_id}")
def proof(capsule_id: uuid.UUID, version_number: int = Path(..., ge=1), evidence_version_id: uuid.UUID = Path(...),
          ctx: AuthContext = Depends(require(P.EVIDENCE_READ)), db: Session = Depends(get_db)):
    return service.get_proof(db, ctx, capsule_id, version_number, evidence_version_id)


@router.post("/capsules/{capsule_id}/versions/{version_number}/verify")
def verify(capsule_id: uuid.UUID, version_number: int = Path(..., ge=1),
           ctx: AuthContext = Depends(require(P.EVIDENCE_VERIFY, P.REGISTRY_READ)),
           db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
           storage: Storage = Depends(get_storage), client: CompellioClient | None = Depends(get_registry_client)):
    hit_limit(settings, f"capsule-verify:{ctx.user.id}", 30, 60)
    return service.verify_capsule(db, storage, ctx, client, capsule_id, version_number)
