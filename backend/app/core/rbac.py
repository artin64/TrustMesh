"""Role-based access control matrix. Enforced server-side on every request."""
from __future__ import annotations

from enum import Enum


class Role(str, Enum):
    OWNER = "owner"
    SECURITY_ADMIN = "security_admin"
    SECURITY_ANALYST = "security_analyst"
    AUDITOR = "auditor"
    VIEWER = "viewer"


class Permission(str, Enum):
    ORG_UPDATE = "org:update"
    MEMBER_READ = "member:read"
    MEMBER_MANAGE = "member:manage"
    INVITATION_MANAGE = "invitation:manage"
    INCIDENT_READ = "incident:read"
    INCIDENT_WRITE = "incident:write"
    INCIDENT_TRANSITION = "incident:transition"
    EVIDENCE_READ = "evidence:read"
    EVIDENCE_UPLOAD = "evidence:upload"
    EVIDENCE_SHARE = "evidence:share"
    EVIDENCE_DOWNLOAD = "evidence:download"
    EVIDENCE_VERIFY = "evidence:verify"
    ACK_READ = "ack:read"
    ACK_CREATE = "ack:create"
    AUDIT_READ = "audit:read"
    REGISTRY_READ = "registry:read"
    REGISTRY_MANAGE = "registry:manage"
    INTEGRATION_READ = "integration:read"
    TELEMETRY_READ = "telemetry:read"
    TELEMETRY_MANAGE = "telemetry:manage"
    HANDOVER_READ = "handover:read"
    HANDOVER_CREATE = "handover:create"
    HANDOVER_RECEIVE = "handover:receive"


P = Permission
_VIEWER = frozenset({P.MEMBER_READ, P.INCIDENT_READ, P.EVIDENCE_READ, P.EVIDENCE_VERIFY,
                     P.ACK_READ, P.REGISTRY_READ, P.INTEGRATION_READ, P.HANDOVER_READ, P.TELEMETRY_READ})
_AUDITOR = _VIEWER | {P.AUDIT_READ}
_ANALYST = _VIEWER | {P.INCIDENT_WRITE, P.INCIDENT_TRANSITION, P.EVIDENCE_UPLOAD, P.EVIDENCE_SHARE,
                      P.EVIDENCE_DOWNLOAD, P.ACK_CREATE, P.REGISTRY_MANAGE, P.HANDOVER_CREATE, P.HANDOVER_RECEIVE}
_ADMIN = _ANALYST | {P.MEMBER_MANAGE, P.INVITATION_MANAGE, P.AUDIT_READ, P.TELEMETRY_MANAGE}
_OWNER = _ADMIN | {P.ORG_UPDATE}

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.OWNER: frozenset(_OWNER),
    Role.SECURITY_ADMIN: frozenset(_ADMIN),
    Role.SECURITY_ANALYST: frozenset(_ANALYST),
    Role.AUDITOR: frozenset(_AUDITOR),
    Role.VIEWER: frozenset(_VIEWER),
}

_ADMIN_MANAGEABLE = frozenset({Role.SECURITY_ANALYST, Role.AUDITOR, Role.VIEWER})


def has_permission(role: Role | str | None, permission: Permission) -> bool:
    if role is None:
        return False
    try:
        return permission in ROLE_PERMISSIONS[Role(role)]
    except (KeyError, ValueError):
        return False


def can_assign_role(actor: Role | str, target_role: Role | str) -> bool:
    """Owners assign any role; admins only roles below admin; nobody else."""
    actor, target_role = Role(actor), Role(target_role)
    if actor is Role.OWNER:
        return True
    return actor is Role.SECURITY_ADMIN and target_role in _ADMIN_MANAGEABLE


def can_manage_member(actor: Role | str, member_current_role: Role | str) -> bool:
    return can_assign_role(actor, member_current_role)
