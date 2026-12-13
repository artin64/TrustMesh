"""Pure decision logic for document verification.

Design rules (from the product specification):
* INTEGRITY_CONFIRMED requires a *real* registry read-back that agrees.
* A registry/network failure is never reported as tampering.
* A hash that disagrees with the record is reported as compromised, with the
  precise basis of that statement.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Outcome(str, Enum):
    INTEGRITY_CONFIRMED = "INTEGRITY_CONFIRMED"
    INTEGRITY_COMPROMISED = "INTEGRITY_COMPROMISED"
    EVIDENCE_NOT_FOUND = "EVIDENCE_NOT_FOUND"
    REGISTRY_UNAVAILABLE = "REGISTRY_UNAVAILABLE"
    VERIFICATION_INCOMPLETE = "VERIFICATION_INCOMPLETE"


class RegistryState(str, Enum):
    DATA_RETURNED = "data_returned"
    UNAVAILABLE = "unavailable"
    NOT_CONFIGURED = "not_configured"
    NOT_REGISTERED = "not_registered"
    NOT_FOUND = "not_found"
    INVALID_RESPONSE = "invalid_response"


@dataclass(frozen=True)
class RegistryObservation:
    state: RegistryState
    sha256: Optional[str] = None
    payload_sha256: Optional[str] = None
    registry_checksum: Optional[str] = None
    blockchain_checksum: Optional[str] = None
    payload_check: str = "not_checked"
    blockchain_check: str = "not_checked"
    tar_id: Optional[str] = None
    tar_version: Optional[int] = None


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    local_check: str
    registry_check: str
    findings: tuple[str, ...] = field(default_factory=tuple)


def decide(*, record_found: bool, computed_sha256: str, recorded_sha256: Optional[str],
           registry: RegistryObservation) -> Decision:
    if not record_found or recorded_sha256 is None:
        return Decision(Outcome.EVIDENCE_NOT_FOUND, "not_performed", "not_performed")

    computed, recorded = computed_sha256.lower(), recorded_sha256.lower()
    findings: list[str] = []
    local = "match" if computed == recorded else "mismatch"
    if local == "mismatch":
        findings.append("document_differs_from_recorded_hash")

    registry_hash: Optional[str] = None
    state = registry.state
    if state is RegistryState.DATA_RETURNED:
        if registry.sha256:
            registry_hash = registry.sha256.lower()
        else:
            state = RegistryState.INVALID_RESPONSE

    if registry_hash is not None:
        registry_check = "match" if registry_hash == computed else "mismatch"
        if registry_hash != computed:
            findings.append("registry_hash_differs_from_document")
        if registry_hash != recorded:
            findings.append("registry_hash_differs_from_recorded_hash")
    else:
        registry_check = state.value

    if registry.payload_check == "mismatch":
        findings.append("tar_payload_checksum_mismatch")
    if registry.blockchain_check == "mismatch":
        findings.append("blockchain_checksum_mismatch")

    if findings:
        return Decision(Outcome.INTEGRITY_COMPROMISED, local, registry_check, tuple(findings))
    if registry_hash is not None and registry.payload_check == "match" and registry.blockchain_check == "match":
        return Decision(Outcome.INTEGRITY_CONFIRMED, local, registry_check)
    if state in (RegistryState.UNAVAILABLE, RegistryState.NOT_CONFIGURED):
        return Decision(Outcome.REGISTRY_UNAVAILABLE, local, registry_check, (f"registry_{state.value}",))
    if registry_hash is not None:
        missing = []
        if registry.payload_check != "match":
            missing.append("registry_payload_checksum_not_confirmed")
        if registry.blockchain_check != "match":
            missing.append("blockchain_checksum_not_confirmed")
        return Decision(Outcome.VERIFICATION_INCOMPLETE, local, registry_check, tuple(missing))
    return Decision(Outcome.VERIFICATION_INCOMPLETE, local, registry_check, (f"registry_{state.value}",))
