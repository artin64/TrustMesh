"""Registry payloads: SHA-256 and the minimum metadata - never document content,
file names, titles or descriptions. Identifiers are opaque UUIDs."""
from __future__ import annotations

import re
from typing import Any, Optional

SCHEMA_VERSION = "1.0"
EVIDENCE_TYPE = "trustmesh.evidence-record"
CHECKPOINT_TYPE = "trustmesh.chain-checkpoint"
CAPSULE_TYPE = "trustmesh.evidence-capsule"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def evidence_payload(*, record_id: str, incident_id: str, evidence_id: str, organization_id: str,
                     version_number: int, sha256: str, size_bytes: int, event_seq: int,
                     event_hash: str, recorded_at: str) -> dict:
    return {
        "type": EVIDENCE_TYPE,
        "schemaVersion": SCHEMA_VERSION,
        "recordId": record_id,
        "evidence": {"hashAlgorithm": "SHA-256", "sha256": sha256, "sizeBytes": size_bytes, "version": version_number},
        "reference": {"incidentId": incident_id, "evidenceId": evidence_id, "organizationId": organization_id},
        "localChain": {"eventSeq": event_seq, "eventHash": event_hash},
        "recordedAt": recorded_at,
    }


def checkpoint_payload(*, record_id: str, incident_id: str, organization_id: str, head_seq: int,
                       head_hash: str, recorded_at: str) -> dict:
    return {
        "type": CHECKPOINT_TYPE,
        "schemaVersion": SCHEMA_VERSION,
        "recordId": record_id,
        "chain": {"incidentId": incident_id, "headSeq": head_seq, "headHash": head_hash, "hashAlgorithm": "SHA-256"},
        "reference": {"organizationId": organization_id},
        "recordedAt": recorded_at,
    }


def capsule_payload(*, record_id: str, capsule_id: str, capsule_version: int, incident_reference: str,
                    organization_id: str, merkle_algorithm: str, merkle_root: str, evidence_count: int,
                    manifest_sha256: str, recorded_at: str) -> dict:
    """Commit only opaque identifiers and hashes; never include incident text or document metadata."""
    if not _SHA256.fullmatch(merkle_root) or not _SHA256.fullmatch(manifest_sha256):
        raise ValueError("capsule roots and manifest fingerprints must be lowercase SHA-256")
    if merkle_algorithm != "trustmesh-merkle-sha256-v1" or capsule_version < 1 or evidence_count < 1:
        raise ValueError("unsupported capsule commitment parameters")
    return {
        "type": CAPSULE_TYPE,
        "schemaVersion": SCHEMA_VERSION,
        "recordId": record_id,
        "capsule": {
            "capsuleId": capsule_id,
            "version": capsule_version,
            "merkle": {"algorithm": merkle_algorithm, "root": merkle_root},
            "manifestSha256": manifest_sha256,
            "evidenceCount": evidence_count,
        },
        "reference": {"incidentReference": incident_reference, "organizationId": organization_id},
        "recordedAt": recorded_at,
    }


def evidence_claims(data: Any) -> tuple[Optional[str], Optional[str]]:
    """Extract (sha256, recordId) from registry-returned data; None when absent/malformed."""
    if not isinstance(data, dict):
        return None, None
    ev = data.get("evidence")
    sha = ev.get("sha256") if isinstance(ev, dict) else None
    sha = sha if isinstance(sha, str) and _SHA256.match(sha) else None
    rid = data.get("recordId")
    return sha, rid if isinstance(rid, str) else None


def checkpoint_claims(data: Any) -> tuple[Optional[int], Optional[str]]:
    """Extract (headSeq, headHash) from a checkpoint record."""
    if not isinstance(data, dict) or not isinstance(data.get("chain"), dict):
        return None, None
    chain = data["chain"]
    seq, h = chain.get("headSeq"), chain.get("headHash")
    return (seq if isinstance(seq, int) and not isinstance(seq, bool) else None,
            h if isinstance(h, str) and _SHA256.match(h) else None)


def capsule_claims(data: Any) -> tuple[Optional[str], Optional[int], Optional[str], Optional[str], Optional[str]]:
    """Extract the capsule identity/version/root/manifest and record ID from a TAR payload."""
    if not isinstance(data, dict) or not isinstance(data.get("capsule"), dict):
        return None, None, None, None, None
    capsule = data["capsule"]
    merkle = capsule.get("merkle")
    merkle = merkle if isinstance(merkle, dict) else {}
    capsule_id, version = capsule.get("capsuleId"), capsule.get("version")
    root, manifest_hash = merkle.get("root"), capsule.get("manifestSha256")
    record_id = data.get("recordId")
    return (
        capsule_id if isinstance(capsule_id, str) else None,
        version if isinstance(version, int) and not isinstance(version, bool) else None,
        root if isinstance(root, str) and _SHA256.fullmatch(root) else None,
        manifest_hash if isinstance(manifest_hash, str) and _SHA256.fullmatch(manifest_hash) else None,
        record_id if isinstance(record_id, str) else None,
    )
