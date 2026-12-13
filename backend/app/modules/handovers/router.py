from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Path
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.rbac import Permission as P
from app.modules.auth.deps import get_registry_client, hit_limit, require
from app.modules.auth.service import AuthContext
from app.modules.handovers import service
from app.schemas import (HandoverCreateIn, HandoverSignatureIn, HandoverVerificationIn,
                         SigningKeyChallengeIn, SigningKeyProofIn)

router = APIRouter(prefix="/api", tags=["signed-handovers"])


@router.get("/organizations/current/signing-keys")
def list_signing_keys(ctx: AuthContext = Depends(require(P.MEMBER_READ)), db: Session = Depends(get_db)):
    return {"items": service.list_keys(db, ctx)}


@router.post("/organizations/current/signing-keys/challenges", status_code=201)
def create_signing_key_challenge(body: SigningKeyChallengeIn,
                                 ctx: AuthContext = Depends(require(P.MEMBER_MANAGE)),
                                 db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    hit_limit(settings, f"signing-key-write:{ctx.user.id}", 10, 60)
    return service.create_key_registration_challenge(db, ctx, body.public_key, body.display_name)


@router.post("/organizations/current/signing-keys/challenges/{challenge_id}/verify", status_code=201)
def prove_signing_key_possession(challenge_id: uuid.UUID, body: SigningKeyProofIn,
                                 ctx: AuthContext = Depends(require(P.MEMBER_MANAGE)),
                                 db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    hit_limit(settings, f"signing-key-write:{ctx.user.id}", 10, 60)
    return service.prove_key_possession(db, ctx, challenge_id, body.signature)


@router.post("/organizations/current/signing-keys/{key_id}/revoke")
def revoke_signing_key(key_id: str = Path(..., min_length=1, max_length=96),
                        ctx: AuthContext = Depends(require(P.MEMBER_MANAGE)), db: Session = Depends(get_db),
                        settings: Settings = Depends(get_settings)):
    hit_limit(settings, f"signing-key-write:{ctx.user.id}", 10, 60)
    return service.revoke_key(db, ctx, key_id)


@router.post("/capsules/{capsule_id}/versions/{version_number}/handovers", status_code=201)
def create_handover(capsule_id: uuid.UUID, version_number: int = Path(..., ge=1), body: HandoverCreateIn = ...,
                    ctx: AuthContext = Depends(require(P.HANDOVER_CREATE, P.EVIDENCE_SHARE, P.REGISTRY_MANAGE)),
                    db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
                    registry=Depends(get_registry_client)):
    hit_limit(settings, f"handover-write:{ctx.user.id}", 20, 60)
    return service.create_handover(db, ctx, capsule_id, version_number, body.receiver_organization_id,
                                   body.sender_key_id, body.idempotency_key, registry)


@router.post("/handovers/{handover_id}/commitment-signature")
def sign_handover(handover_id: uuid.UUID, body: HandoverSignatureIn,
                  ctx: AuthContext = Depends(require(P.HANDOVER_CREATE, P.REGISTRY_MANAGE)),
                  db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
                  registry=Depends(get_registry_client)):
    hit_limit(settings, f"handover-sign:{ctx.user.id}", 20, 60)
    return service.sign_handover(db, ctx, handover_id, body.signature, registry)


@router.get("/handovers")
def list_handovers(ctx: AuthContext = Depends(require(P.HANDOVER_READ)), db: Session = Depends(get_db)):
    return service.list_handovers(db, ctx)


@router.get("/handovers/{handover_id}")
def get_handover(handover_id: uuid.UUID, ctx: AuthContext = Depends(require(P.HANDOVER_READ)),
                 db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
                 registry=Depends(get_registry_client)):
    hit_limit(settings, f"handover-verify:{ctx.user.id}", 30, 60)
    return service.get_handover(db, ctx, handover_id, registry)


@router.get("/handovers/{handover_id}/package")
def handover_package(handover_id: uuid.UUID,
                     ctx: AuthContext = Depends(require(P.HANDOVER_READ, P.HANDOVER_RECEIVE,
                                                       P.EVIDENCE_DOWNLOAD, P.REGISTRY_READ)),
                     db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
                     registry=Depends(get_registry_client)):
    hit_limit(settings, f"handover-package:{ctx.user.id}", 20, 60)
    return service.handover_package(db, ctx, handover_id, registry)


@router.get("/handovers/{handover_id}/bundle")
def handover_verification_bundle(handover_id: uuid.UUID,
                                 ctx: AuthContext = Depends(require(P.HANDOVER_READ, P.REGISTRY_READ)),
                                 db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
                                 registry=Depends(get_registry_client)):
    hit_limit(settings, f"handover-bundle:{ctx.user.id}", 20, 60)
    return service.handover_bundle(db, ctx, handover_id, registry)


@router.post("/handovers/{handover_id}/verification")
def prepare_receiver_verification(handover_id: uuid.UUID, body: HandoverVerificationIn,
                                  ctx: AuthContext = Depends(require(P.HANDOVER_RECEIVE, P.REGISTRY_READ)),
                                  db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
                                  registry=Depends(get_registry_client)):
    hit_limit(settings, f"handover-receive:{ctx.user.id}", 15, 60)
    return service.prepare_receiver_receipt(db, ctx, handover_id, body, registry)


@router.post("/handovers/{handover_id}/receipt-signature")
def sign_receiver_receipt(handover_id: uuid.UUID, body: HandoverSignatureIn,
                          ctx: AuthContext = Depends(require(P.HANDOVER_RECEIVE, P.REGISTRY_MANAGE)),
                          db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
                          registry=Depends(get_registry_client)):
    hit_limit(settings, f"handover-receive:{ctx.user.id}", 15, 60)
    return service.sign_receiver_receipt(db, ctx, handover_id, body.signature, registry)
