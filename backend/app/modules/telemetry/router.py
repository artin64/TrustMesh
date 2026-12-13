"""Authenticated Suricata EVE ingestion and organization-scoped investigation APIs."""
from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.errors import UnsupportedMedia, Unprocessable
from app.core.rbac import Permission as P
from app.core.storage import Storage
from app.modules.auth.deps import get_storage, rate_limit, require
from app.modules.auth.service import AuthContext
from app.modules.telemetry import service
from app.modules.telemetry.eve import InvalidEveRecord, split_eve_body
from app.schemas import TelemetryIncidentLinkIn, TelemetrySensorCreateIn

router = APIRouter(prefix="/api/telemetry", tags=["telemetry"])


def _sensor_auth(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)):
    return service.authenticate_sensor(db, authorization)


@router.get("/sensors")
def sensors(ctx: AuthContext = Depends(require(P.TELEMETRY_READ)), db: Session = Depends(get_db)):
    return {"items": service.list_sensors(db, ctx.org_id)}


@router.post("/sensors", status_code=201)
def register_sensor(body: TelemetrySensorCreateIn, response: Response,
                    ctx: AuthContext = Depends(require(P.TELEMETRY_MANAGE)), db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return service.create_sensor(db, ctx, body)


@router.post("/sensors/{sensor_id}/rotate-credential")
def rotate_sensor(sensor_id: uuid.UUID, response: Response,
                  ctx: AuthContext = Depends(require(P.TELEMETRY_MANAGE)), db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return service.rotate_sensor_credential(db, ctx, sensor_id)


@router.post("/sensors/{sensor_id}/revoke")
def revoke_sensor(sensor_id: uuid.UUID, ctx: AuthContext = Depends(require(P.TELEMETRY_MANAGE)),
                  db: Session = Depends(get_db)):
    return service.revoke_sensor(db, ctx, sensor_id)


@router.post("/ingest", dependencies=[Depends(rate_limit("telemetry-ingest", 180, 60))])
async def ingest(request: Request, sensor=Depends(_sensor_auth), db: Session = Depends(get_db)):
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type not in {"application/json", "application/x-ndjson", "application/ndjson"}:
        raise UnsupportedMedia("Use application/json or application/x-ndjson.", code="unsupported_media")
    try:
        raw_records = split_eve_body(await request.body(), media_type)
        return service.ingest_records(db, sensor, raw_records)
    except InvalidEveRecord as exc:
        raise Unprocessable(str(exc), code="invalid_eve_record") from None


@router.post("/heartbeat", dependencies=[Depends(rate_limit("telemetry-heartbeat", 300, 60))])
def heartbeat(sensor=Depends(_sensor_auth), db: Session = Depends(get_db)):
    return service.heartbeat(db, sensor)


@router.get("/events")
def events(event_type: Optional[str] = Query(None, max_length=64, pattern=r"^[a-z0-9_.-]{1,64}$"),
           sensor_id: Optional[uuid.UUID] = Query(None), q: Optional[str] = Query(None, max_length=100),
           page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=100),
           ctx: AuthContext = Depends(require(P.TELEMETRY_READ)), db: Session = Depends(get_db)):
    return service.list_events(db, ctx.org_id, event_type=event_type, sensor_id=sensor_id,
                               query=q, page=page, page_size=page_size)


@router.get("/events/{event_id}")
def event_detail(event_id: uuid.UUID, ctx: AuthContext = Depends(require(P.TELEMETRY_READ)),
                 db: Session = Depends(get_db)):
    return service.get_event(db, ctx.org_id, event_id)[2]


@router.get("/events/{event_id}/raw")
def event_raw(event_id: uuid.UUID, ctx: AuthContext = Depends(require(P.TELEMETRY_READ)),
              db: Session = Depends(get_db)):
    event, _sensor, _view = service.get_event(db, ctx.org_id, event_id)
    return Response(event.raw_record, media_type="application/json", headers={
        "Content-Disposition": f'inline; filename="suricata-eve-{event.id}.json"',
        "X-Source-SHA256": event.source_digest, "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    })


@router.post("/events/{event_id}/incidents")
def link_incident(event_id: uuid.UUID, body: TelemetryIncidentLinkIn,
                  ctx: AuthContext = Depends(require(P.TELEMETRY_READ, P.INCIDENT_WRITE)),
                  db: Session = Depends(get_db)):
    return service.link_event_to_incident(db, ctx, event_id, body.incident_id)


@router.post("/events/{event_id}/preserve")
def preserve_event(event_id: uuid.UUID, body: TelemetryIncidentLinkIn,
                   ctx: AuthContext = Depends(require(P.TELEMETRY_READ, P.EVIDENCE_UPLOAD)),
                   db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
                   storage: Storage = Depends(get_storage)):
    return service.preserve_event(db, settings, storage, ctx, event_id, body.incident_id)
