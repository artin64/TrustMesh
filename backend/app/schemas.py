"""Request schemas. Unknown fields are rejected (no mass assignment)."""
from __future__ import annotations

import re
import uuid
from typing import Annotated, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from app.core.incident_state import IncidentStatus
from app.core.rbac import Role
from app.core.textutil import clean_text

EMAIL_RE = r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}$"
SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$")

Email = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=5, max_length=320, pattern=EMAIL_RE)]
Token = Annotated[str, StringConstraints(min_length=10, max_length=200)]
Secret = Annotated[str, StringConstraints(min_length=1, max_length=256)]
Short = Annotated[str, StringConstraints(min_length=3, max_length=200)]
Comment = Annotated[str, StringConstraints(max_length=2000)]
LongText = Annotated[str, StringConstraints(max_length=10000)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterIn(Strict):
    email: Email
    full_name: Annotated[str, StringConstraints(min_length=2, max_length=200)]
    password: Secret
    invitation_token: Optional[Token] = None

    @field_validator("full_name")
    @classmethod
    def _clean(cls, v: str) -> str:
        v = clean_text(v)
        if len(v) < 2:
            raise ValueError("too short")
        return v


class LoginIn(Strict):
    email: Email
    password: Secret


class SwitchOrgIn(Strict):
    organization_id: uuid.UUID


class PasswordResetRequestIn(Strict):
    email: Email


class PasswordResetConfirmIn(Strict):
    token: Token
    new_password: Secret


class ChangePasswordIn(Strict):
    current_password: Secret
    new_password: Secret


class OrgCreateIn(Strict):
    name: Short
    slug: Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=3, max_length=63)]

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = clean_text(v)
        if len(v) < 3:
            raise ValueError("too short")
        return v

    @field_validator("slug")
    @classmethod
    def _slug(cls, v: str) -> str:
        if not SLUG_RE.match(v):
            raise ValueError("lowercase letters, digits and hyphens only; must start and end with a letter or digit")
        return v


class OrgUpdateIn(Strict):
    name: Short

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return clean_text(v)


class InviteIn(Strict):
    email: Email
    role: Role


class RoleChangeIn(Strict):
    role: Role


class TokenIn(Strict):
    token: Token


class IncidentCreateIn(Strict):
    title: Short
    description: LongText = ""
    severity: Annotated[str, StringConstraints(pattern=r"^(low|medium|high|critical)$")] = "medium"
    notified_organization_id: Optional[uuid.UUID] = None

    @field_validator("title")
    @classmethod
    def _title(cls, v: str) -> str:
        return clean_text(v)

    @field_validator("description")
    @classmethod
    def _desc(cls, v: str) -> str:
        return clean_text(v, multiline=True)


class IncidentUpdateIn(Strict):
    title: Optional[Short] = None
    description: Optional[LongText] = None
    severity: Optional[Annotated[str, StringConstraints(pattern=r"^(low|medium|high|critical)$")]] = None
    notified_organization_id: Optional[uuid.UUID] = None

    @field_validator("title")
    @classmethod
    def _title(cls, v: Optional[str]) -> Optional[str]:
        return clean_text(v) if v is not None else v

    @field_validator("description")
    @classmethod
    def _desc(cls, v: Optional[str]) -> Optional[str]:
        return clean_text(v, multiline=True) if v is not None else v


class TransitionIn(Strict):
    to_status: IncidentStatus
    comment: Optional[Comment] = None

    @field_validator("comment")
    @classmethod
    def _c(cls, v: Optional[str]) -> Optional[str]:
        return clean_text(v, multiline=True) if v else v


class AckIn(Strict):
    action: Annotated[str, StringConstraints(pattern=r"^(acknowledged|rejected|commented)$")]
    comment: Comment = ""
    evidence_id: Optional[uuid.UUID] = None
    evidence_version_id: Optional[uuid.UUID] = None

    @field_validator("comment")
    @classmethod
    def _c(cls, v: str) -> str:
        return clean_text(v, multiline=True)


class EvidenceCapsuleCreateIn(Strict):
    title: Short
    description: LongText = ""

    @field_validator("title")
    @classmethod
    def _capsule_title(cls, v: str) -> str:
        v = clean_text(v)
        if len(v) < 3:
            raise ValueError("too short")
        return v

    @field_validator("description")
    @classmethod
    def _capsule_description(cls, v: str) -> str:
        return clean_text(v, multiline=True)


class EvidenceCapsuleItemIn(Strict):
    evidence_version_id: uuid.UUID


class SigningKeyChallengeIn(Strict):
    public_key: Annotated[str, StringConstraints(min_length=43, max_length=43, pattern=r"^[A-Za-z0-9_-]{43}$")]
    display_name: Annotated[str, StringConstraints(max_length=80)] = ""

    @field_validator("display_name")
    @classmethod
    def _signing_key_display_name(cls, v: str) -> str:
        return clean_text(v)


class SigningKeyProofIn(Strict):
    signature: Annotated[str, StringConstraints(min_length=86, max_length=86, pattern=r"^[A-Za-z0-9_-]{86}$")]


class HandoverCreateIn(Strict):
    receiver_organization_id: uuid.UUID
    sender_key_id: Annotated[str, StringConstraints(min_length=1, max_length=96)]
    idempotency_key: uuid.UUID


class HandoverSignatureIn(Strict):
    signature: Annotated[str, StringConstraints(min_length=86, max_length=86, pattern=r"^[A-Za-z0-9_-]{86}$")]


class HandoverFileCheck(Strict):
    evidence_version_id: uuid.UUID
    sha256: Optional[Annotated[str, StringConstraints(min_length=64, max_length=64,
                                                      pattern=r"^[0-9a-f]{64}$")]] = None
    size_bytes: Optional[Annotated[int, Field(ge=0, le=2_147_483_647)]] = None
    error_code: Optional[Annotated[str, StringConstraints(pattern=r"^(download_failed|file_unavailable)$")]] = None

    @model_validator(mode="after")
    def _received_file_fields(self):
        has_bytes = self.sha256 is not None and self.size_bytes is not None and self.error_code is None
        has_failure = self.sha256 is None and self.size_bytes is None and self.error_code is not None
        if not (has_bytes or has_failure):
            raise ValueError("Provide both the downloaded file hash and size, or one retrieval error code.")
        return self


class HandoverVerificationIn(Strict):
    receiver_key_id: Annotated[str, StringConstraints(min_length=1, max_length=96)]
    decision: Annotated[str, StringConstraints(pattern=r"^(accepted|rejected)$")]
    rejection_reason: Annotated[str, StringConstraints(max_length=1000)] = ""
    files: Annotated[list[HandoverFileCheck], Field(min_length=1, max_length=1000)]

    @field_validator("rejection_reason")
    @classmethod
    def _clean_rejection_reason(cls, value: str) -> str:
        return clean_text(value, multiline=True)

    @model_validator(mode="after")
    def _decision_reason(self):
        if self.decision == "rejected" and len(self.rejection_reason.strip()) < 3:
            raise ValueError("A rejection requires a specific reason.")
        if self.decision == "accepted" and self.rejection_reason:
            raise ValueError("An acceptance cannot include a rejection reason.")
        return self


class TelemetrySensorCreateIn(Strict):
    display_name: Annotated[str, StringConstraints(min_length=3, max_length=120)]
    ingestion_mode: Literal["LIVE", "REPLAY", "FILE_INGEST", "SYNTHETIC"]

    @field_validator("display_name")
    @classmethod
    def _clean_sensor_name(cls, value: str) -> str:
        value = clean_text(value)
        if len(value) < 3:
            raise ValueError("too short")
        return value


class TelemetryIncidentLinkIn(Strict):
    incident_id: uuid.UUID
