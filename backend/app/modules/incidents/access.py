"""Pure visibility rules. Anything not visible to an organization is answered with 404,
so the existence of other organizations' data is never revealed (IDOR protection)."""
from __future__ import annotations

from typing import Any, Optional

from app.core.incident_state import Side


def side_of(incident: Any, org_id: Any) -> Optional[Side]:
    """REPORTER: always. RECIPIENT: only once the incident has left draft. None: no access."""
    if org_id is None:
        return None
    if incident.reporting_organization_id == org_id:
        return Side.REPORTER
    if incident.notified_organization_id == org_id and incident.status != "draft":
        return Side.RECIPIENT
    return None


def evidence_visible(evidence: Any, incident: Any, org_id: Any) -> bool:
    """Owner always; the counterparty only for evidence explicitly shared with it."""
    if side_of(incident, org_id) is None:
        return False
    return evidence.owner_organization_id == org_id or evidence.visibility == "shared"


def counterparty_id(incident: Any, org_id: Any) -> Optional[Any]:
    return incident.notified_organization_id if incident.reporting_organization_id == org_id else incident.reporting_organization_id
