from __future__ import annotations

import uuid
from typing import Optional

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import Conflict, Forbidden, NotFound
from app.core.rbac import Role
from app.models import Membership, Organization
from app.modules.audit.service import record_audit
from app.modules.auth.service import AuthContext


def create_organization(db: Session, settings: Settings, ctx: AuthContext, name: str, slug: str) -> Organization:
    if not settings.registration_open:
        raise Forbidden("Organization creation is disabled on this deployment. Contact the platform operator.",
                        code="org_creation_disabled")
    clash = db.scalar(select(Organization.id).where(or_(func.lower(Organization.name) == name.lower(),
                                                        Organization.slug == slug)))
    if clash is not None:
        raise Conflict("An organization with this name or identifier already exists.", code="organization_exists")
    org = Organization(name=name, slug=slug, created_by_user_id=ctx.user.id)
    db.add(org)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise Conflict("An organization with this name or identifier already exists.", code="organization_exists")
    db.add(Membership(organization_id=org.id, user_id=ctx.user.id, role=Role.OWNER.value))
    ctx.session.active_organization_id = org.id
    ctx.org_id, ctx.role = org.id, Role.OWNER
    record_audit(db, org_id=org.id, actor_user_id=ctx.user.id, event_type="organization.created",
                 object_type="organization", object_id=org.id, payload={"name": name, "slug": slug}, ip=ctx.ip)
    db.commit()
    return org


def get_current(db: Session, ctx: AuthContext) -> Organization:
    org = db.get(Organization, ctx.org_id)
    if org is None:
        raise NotFound("Organization not found.")
    return org


def update_organization(db: Session, ctx: AuthContext, name: str) -> Organization:
    org = get_current(db, ctx)
    clash = db.scalar(select(Organization.id).where(func.lower(Organization.name) == name.lower(),
                                                    Organization.id != org.id))
    if clash is not None:
        raise Conflict("An organization with this name already exists.", code="organization_exists")
    old, org.name = org.name, name
    record_audit(db, org_id=org.id, actor_user_id=ctx.user.id, event_type="organization.renamed",
                 object_type="organization", object_id=org.id, payload={"from": old, "to": name}, ip=ctx.ip)
    db.commit()
    return org


def lookup_by_slug(db: Session, slug: str, *, exclude: Optional[uuid.UUID]) -> Organization:
    """Exact-match only (no listing/search): organizations cannot be enumerated."""
    org = db.scalar(select(Organization).where(Organization.slug == slug.lower(), Organization.status == "active"))
    if org is None or org.id == exclude:
        raise NotFound("No organization with this identifier.")
    return org
