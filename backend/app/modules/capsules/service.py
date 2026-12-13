"""Capsule lifecycle, immutable manifests, inclusion proofs and complete verification."""
from __future__ import annotations

import hashlib
import uuid
from typing import Any, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.canonical import canonical_json
from app.core.chain import format_timestamp
from app.core.clock import utcnow
from app.core.errors import Conflict, NotFound, Unprocessable
from app.core.merkle import ALGORITHM, MerkleTree, build_tree, hash_leaf, verify_proof
from app.core.storage import Storage
from app.core.verification_logic import RegistryState
from app.integrations.compellio import CompellioClient
from app.integrations.compellio import payloads
from app.models import (Evidence, EvidenceCapsule, EvidenceCapsuleDraftItem, EvidenceCapsuleVersion,
                        EvidenceEvent, EvidenceVersion, Incident, RegistryRecord)
from app.modules.audit.service import record_audit, record_incident_event, verify_incident_chain
from app.modules.auth.service import AuthContext
from app.modules.incidents.service import get_visible
from app.modules.registry.service import (enqueue_capsule_version, enqueue_checkpoint, fetch_anchors,
                                          observe_registry)
from app.schemas import EvidenceCapsuleCreateIn

MAX_CAPSULE_ITEMS = 1000
MANIFEST_SCHEMA = "trustmesh.evidence-capsule-manifest.v1"
LEAF_SCHEMA = "trustmesh.evidence-capsule-leaf.v1"


def _get_capsule(db: Session, ctx: AuthContext, capsule_id: uuid.UUID, *, for_update: bool = False):
    stmt = select(EvidenceCapsule).where(EvidenceCapsule.id == capsule_id,
                                         EvidenceCapsule.organization_id == ctx.org_id)
    if for_update:
        stmt = stmt.with_for_update()
    capsule = db.scalar(stmt)
    if capsule is None:
        raise NotFound("Evidence Capsule not found.")
    incident, _ = get_visible(db, ctx.org_id, capsule.incident_id)
    return capsule, incident


def _latest_version(db: Session, capsule_id: uuid.UUID) -> Optional[EvidenceCapsuleVersion]:
    return db.scalar(select(EvidenceCapsuleVersion).where(EvidenceCapsuleVersion.capsule_id == capsule_id)
                     .order_by(EvidenceCapsuleVersion.version_number.desc()).limit(1))


def _registry_out(db: Session, version: Optional[EvidenceCapsuleVersion]) -> Optional[dict]:
    if version is None:
        return None
    record = db.scalar(select(RegistryRecord).where(RegistryRecord.subject_type == "capsule_version",
                                                   RegistryRecord.subject_id == version.id))
    if record is None:
        return None
    return {
        "status": record.status,
        "tar_id": record.external_id,
        "tar_version": record.external_version,
        "registry_checksum": record.external_checksum,
        "readback_verified_at": record.readback_verified_at,
        "last_error_code": record.last_error_code,
    }


def _draft_items(db: Session, capsule_id: uuid.UUID) -> list[dict]:
    rows = db.execute(
        select(EvidenceCapsuleDraftItem, EvidenceVersion, Evidence)
        .join(EvidenceVersion, EvidenceVersion.id == EvidenceCapsuleDraftItem.evidence_version_id)
        .join(Evidence, Evidence.id == EvidenceVersion.evidence_id)
        .where(EvidenceCapsuleDraftItem.capsule_id == capsule_id)
        .order_by(EvidenceVersion.id)
    ).all()
    return [{"evidence_id": evidence.id, "evidence_version_id": version.id,
             "version_number": version.version_number, "sha256": version.sha256,
             "size_bytes": version.size_bytes, "added_at": item.created_at}
            for item, version, evidence in rows]


def capsule_out(db: Session, capsule: EvidenceCapsule, *, include_draft: bool = False) -> dict:
    latest = _latest_version(db, capsule.id)
    out = {
        "id": capsule.id, "incident_id": capsule.incident_id, "title": capsule.title,
        "description": capsule.description, "status": capsule.status,
        "created_at": capsule.created_at, "updated_at": capsule.updated_at,
        "draft_items": _draft_items(db, capsule.id) if include_draft and capsule.status == "draft" else [],
        "latest_version": None if latest is None else {
            "version_number": latest.version_number, "merkle_algorithm": latest.merkle_algorithm,
            "merkle_root": latest.merkle_root, "manifest_sha256": latest.manifest_sha256,
            "evidence_count": latest.evidence_count, "sealed_at": latest.sealed_at,
            "registry": _registry_out(db, latest),
        },
    }
    return out


def create_capsule(db: Session, ctx: AuthContext, incident_id: uuid.UUID,
                   data: EvidenceCapsuleCreateIn) -> dict:
    incident, _ = get_visible(db, ctx.org_id, incident_id)
    capsule = EvidenceCapsule(incident_id=incident.id, organization_id=ctx.org_id,
                              title=data.title, description=data.description, status="draft",
                              created_by_user_id=ctx.user.id)
    db.add(capsule)
    db.flush()
    record_incident_event(db, incident.id, event_type="capsule.created", actor_user_id=ctx.user.id,
                          organization_id=ctx.org_id, object_type="evidence_capsule", object_id=capsule.id,
                          payload={"capsule_id": capsule.id}, visibility="owner")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="capsule.created",
                 object_type="evidence_capsule", object_id=capsule.id, ip=ctx.ip,
                 payload={"incident_id": incident.id})
    db.commit()
    return capsule_out(db, capsule, include_draft=True)


def list_capsules(db: Session, ctx: AuthContext, incident_id: uuid.UUID, *, page: int, page_size: int) -> dict:
    get_visible(db, ctx.org_id, incident_id)
    condition = (EvidenceCapsule.organization_id == ctx.org_id, EvidenceCapsule.incident_id == incident_id)
    total = db.scalar(select(func.count()).select_from(EvidenceCapsule).where(*condition)) or 0
    rows = db.scalars(select(EvidenceCapsule).where(*condition).order_by(EvidenceCapsule.created_at.desc())
                      .offset((page - 1) * page_size).limit(page_size)).all()
    return {"items": [capsule_out(db, row) for row in rows], "total": total, "page": page, "page_size": page_size}


def get_capsule(db: Session, ctx: AuthContext, capsule_id: uuid.UUID) -> dict:
    capsule, _ = _get_capsule(db, ctx, capsule_id)
    return capsule_out(db, capsule, include_draft=True)


def add_item(db: Session, ctx: AuthContext, capsule_id: uuid.UUID, evidence_version_id: uuid.UUID) -> dict:
    capsule, incident = _get_capsule(db, ctx, capsule_id, for_update=True)
    if capsule.status != "draft":
        raise Conflict("A sealed Capsule cannot be edited. Start a new draft version first.", code="capsule_sealed")
    evidence_row = db.execute(
        select(EvidenceVersion, Evidence).join(Evidence, Evidence.id == EvidenceVersion.evidence_id)
        .where(EvidenceVersion.id == evidence_version_id, Evidence.incident_id == incident.id,
               Evidence.owner_organization_id == ctx.org_id)
    ).first()
    if evidence_row is None:
        raise NotFound("Evidence version not found.")
    version, evidence = evidence_row
    existing = db.scalar(select(EvidenceCapsuleDraftItem.id).where(
        EvidenceCapsuleDraftItem.capsule_id == capsule.id,
        EvidenceCapsuleDraftItem.evidence_version_id == version.id))
    if existing:
        raise Conflict("This evidence version is already in the Capsule draft.", code="capsule_item_exists")
    count = db.scalar(select(func.count()).select_from(EvidenceCapsuleDraftItem).where(
        EvidenceCapsuleDraftItem.capsule_id == capsule.id)) or 0
    if count >= MAX_CAPSULE_ITEMS:
        raise Unprocessable("A Capsule can contain at most 1000 evidence versions.", code="capsule_item_limit")
    db.add(EvidenceCapsuleDraftItem(capsule_id=capsule.id, evidence_version_id=version.id,
                                    added_by_user_id=ctx.user.id))
    record_incident_event(db, incident.id, event_type="capsule.evidence_added", actor_user_id=ctx.user.id,
                          organization_id=ctx.org_id, object_type="evidence_capsule", object_id=capsule.id,
                          payload={"evidence_id": evidence.id, "evidence_version_id": version.id,
                                   "sha256": version.sha256}, visibility="owner")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="capsule.evidence_added",
                 object_type="evidence_capsule", object_id=capsule.id, ip=ctx.ip,
                 payload={"evidence_version_id": version.id, "sha256": version.sha256})
    db.commit()
    return capsule_out(db, capsule, include_draft=True)


def remove_item(db: Session, ctx: AuthContext, capsule_id: uuid.UUID, evidence_version_id: uuid.UUID) -> dict:
    capsule, incident = _get_capsule(db, ctx, capsule_id, for_update=True)
    if capsule.status != "draft":
        raise Conflict("A sealed Capsule cannot be edited. Start a new draft version first.", code="capsule_sealed")
    item = db.scalar(select(EvidenceCapsuleDraftItem).where(
        EvidenceCapsuleDraftItem.capsule_id == capsule.id,
        EvidenceCapsuleDraftItem.evidence_version_id == evidence_version_id))
    if item is None:
        raise NotFound("Evidence version is not in this Capsule draft.")
    db.delete(item)
    record_incident_event(db, incident.id, event_type="capsule.evidence_removed", actor_user_id=ctx.user.id,
                          organization_id=ctx.org_id, object_type="evidence_capsule", object_id=capsule.id,
                          payload={"evidence_version_id": evidence_version_id}, visibility="owner")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="capsule.evidence_removed",
                 object_type="evidence_capsule", object_id=capsule.id, ip=ctx.ip,
                 payload={"evidence_version_id": evidence_version_id})
    db.commit()
    return capsule_out(db, capsule, include_draft=True)


def start_next_draft(db: Session, ctx: AuthContext, capsule_id: uuid.UUID) -> dict:
    capsule, incident = _get_capsule(db, ctx, capsule_id, for_update=True)
    if capsule.status != "sealed":
        raise Conflict("Only a sealed Capsule can start a new version draft.", code="capsule_not_sealed")
    latest = _latest_version(db, capsule.id)
    if latest is None:
        raise Conflict("The Capsule has no sealed version.", code="capsule_version_missing")
    tree = _validated_manifest_tree(capsule, latest, incident)
    if not 1 <= tree.count <= MAX_CAPSULE_ITEMS:
        raise Conflict("The previous Capsule manifest has an invalid item count.", code="capsule_manifest_invalid")
    try:
        version_ids = [uuid.UUID(leaf["evidenceVersionId"]) for leaf in tree.leaves]
    except (KeyError, TypeError, ValueError) as exc:
        raise Conflict("The previous Capsule manifest has an invalid evidence identity.",
                       code="capsule_manifest_invalid") from exc
    capsule.status = "draft"
    for version_id in version_ids:
        db.add(EvidenceCapsuleDraftItem(capsule_id=capsule.id, evidence_version_id=version_id,
                                        added_by_user_id=ctx.user.id))
    record_incident_event(db, incident.id, event_type="capsule.draft_started", actor_user_id=ctx.user.id,
                          organization_id=ctx.org_id, object_type="evidence_capsule", object_id=capsule.id,
                          payload={"next_version": latest.version_number + 1,
                                   "previous_version": latest.version_number}, visibility="owner")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="capsule.draft_started",
                 object_type="evidence_capsule", object_id=capsule.id, ip=ctx.ip,
                 payload={"next_version": latest.version_number + 1})
    db.commit()
    return capsule_out(db, capsule, include_draft=True)


def _leaf(incident: Incident, capsule_id: uuid.UUID, evidence: Evidence,
          version: EvidenceVersion) -> dict[str, Any]:
    return {
        "schema": LEAF_SCHEMA,
        "capsuleId": str(capsule_id),
        "incidentReference": incident.reference,
        "evidenceId": str(evidence.id),
        "evidenceVersionId": str(version.id),
        "evidenceVersion": version.version_number,
        "sha256": version.sha256,
        "sizeBytes": version.size_bytes,
    }


def seal_capsule(db: Session, ctx: AuthContext, capsule_id: uuid.UUID) -> dict:
    capsule, incident = _get_capsule(db, ctx, capsule_id, for_update=True)
    if capsule.status != "draft":
        raise Conflict("Capsule is already sealed; start a new draft to create another version.",
                       code="capsule_already_sealed")
    rows = db.execute(
        select(EvidenceVersion, Evidence).join(Evidence, Evidence.id == EvidenceVersion.evidence_id)
        .join(EvidenceCapsuleDraftItem, EvidenceCapsuleDraftItem.evidence_version_id == EvidenceVersion.id)
        .where(EvidenceCapsuleDraftItem.capsule_id == capsule.id,
               Evidence.incident_id == incident.id, Evidence.owner_organization_id == ctx.org_id)
        .order_by(EvidenceVersion.id)
    ).all()
    if not rows:
        raise Unprocessable("Add at least one evidence version before sealing a Capsule.", code="capsule_empty")
    if len(rows) > MAX_CAPSULE_ITEMS:
        raise Unprocessable("A Capsule can contain at most 1000 evidence versions.", code="capsule_item_limit")

    previous = _latest_version(db, capsule.id)
    version_number = (previous.version_number + 1) if previous else 1
    now = utcnow()
    leaves = [_leaf(incident, capsule.id, evidence, version) for version, evidence in rows]
    tree = build_tree(leaves)
    leaf_hashes = {leaf["evidenceVersionId"]: hash_leaf(leaf) for leaf in tree.leaves}
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "capsuleId": str(capsule.id),
        "incidentReference": incident.reference,
        "version": version_number,
        "merkleAlgorithm": ALGORITHM,
        "merkleRoot": tree.root,
        "evidenceCount": tree.count,
        "sealedAt": format_timestamp(now),
        "items": [{"leaf": leaf, "leafHash": leaf_hashes[leaf["evidenceVersionId"]]} for leaf in tree.leaves],
    }
    manifest_sha256 = hashlib.sha256(canonical_json(manifest)).hexdigest()
    version = EvidenceCapsuleVersion(
        capsule_id=capsule.id, version_number=version_number, merkle_algorithm=ALGORITHM,
        merkle_root=tree.root, manifest_sha256=manifest_sha256, manifest_json=manifest,
        evidence_count=tree.count, created_by_user_id=ctx.user.id, sealed_at=now,
    )
    db.add(version)
    db.flush()
    capsule.status = "sealed"
    capsule_event = record_incident_event(
        db, incident.id, event_type="capsule.sealed", actor_user_id=ctx.user.id,
        organization_id=ctx.org_id, object_type="evidence_capsule_version", object_id=version.id,
        payload={"capsule_id": capsule.id, "version": version_number, "merkle_algorithm": ALGORITHM,
                 "merkle_root": tree.root, "manifest_sha256": manifest_sha256, "evidence_count": tree.count},
        visibility="owner",
    )
    registry_record = enqueue_capsule_version(db, org_id=ctx.org_id, incident=incident,
                                              capsule=capsule, version=version)
    checkpoint = enqueue_checkpoint(db, org_id=ctx.org_id, incident=incident)
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="capsule.sealed",
                 object_type="evidence_capsule_version", object_id=version.id, ip=ctx.ip,
                 payload={"version": version_number, "merkle_root": tree.root,
                          "registry_record_id": registry_record.id,
                          "checkpoint_record_id": checkpoint.id if checkpoint else None,
                          "event_seq": capsule_event.seq})
    db.query(EvidenceCapsuleDraftItem).filter(EvidenceCapsuleDraftItem.capsule_id == capsule.id).delete(
        synchronize_session=False)
    db.commit()
    return version_out(db, capsule, version)


def _validated_manifest_tree(capsule: EvidenceCapsule, version: EvidenceCapsuleVersion,
                             incident: Incident):
    """Validate the stored immutable snapshot before deriving proofs or new drafts from it."""
    manifest = version.manifest_json
    if not isinstance(manifest, dict) or not isinstance(manifest.get("items"), list):
        raise Conflict("The sealed Capsule manifest is invalid.", code="capsule_manifest_invalid")
    items = manifest["items"]
    if not 1 <= len(items) <= MAX_CAPSULE_ITEMS:
        raise Conflict("The sealed Capsule manifest has an invalid item count.", code="capsule_manifest_invalid")
    try:
        leaves: list[dict] = []
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("leaf"), dict):
                raise ValueError("malformed manifest item")
            leaf = item["leaf"]
            if item.get("leafHash") != hash_leaf(leaf):
                raise ValueError("leaf commitment mismatch")
            leaves.append(leaf)
        tree = build_tree(leaves)
        manifest_hash = hashlib.sha256(canonical_json(manifest)).hexdigest()
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise Conflict("The sealed Capsule manifest is invalid.", code="capsule_manifest_invalid") from exc
    expected = {
        "schema": MANIFEST_SCHEMA,
        "capsuleId": str(capsule.id),
        "incidentReference": incident.reference,
        "version": version.version_number,
        "merkleAlgorithm": ALGORITHM,
        "merkleRoot": version.merkle_root,
        "evidenceCount": version.evidence_count,
    }
    if (manifest_hash != version.manifest_sha256 or tree.root != version.merkle_root
            or tree.count != version.evidence_count or any(manifest.get(key) != value for key, value in expected.items())):
        raise Conflict("The sealed Capsule commitment does not match its manifest.", code="capsule_commitment_mismatch")
    return tree


def _find_version(db: Session, capsule: EvidenceCapsule, version_number: int) -> EvidenceCapsuleVersion:
    version = db.scalar(select(EvidenceCapsuleVersion).where(
        EvidenceCapsuleVersion.capsule_id == capsule.id,
        EvidenceCapsuleVersion.version_number == version_number))
    if version is None:
        raise NotFound("Capsule version not found.")
    return version


def version_out(db: Session, capsule: EvidenceCapsule, version: EvidenceCapsuleVersion) -> dict:
    registry = _registry_out(db, version)
    record = db.scalar(select(RegistryRecord).where(RegistryRecord.subject_type == "capsule_version",
                                                   RegistryRecord.subject_id == version.id))
    return {
        "capsule_id": capsule.id, "incident_id": capsule.incident_id,
        "version_id": version.id, "version_number": version.version_number,
        "merkle_algorithm": version.merkle_algorithm, "merkle_root": version.merkle_root,
        "manifest_sha256": version.manifest_sha256, "evidence_count": version.evidence_count,
        "sealed_at": version.sealed_at, "manifest": version.manifest_json,
        "registry": registry,
        "tar_payload_sha256": record.payload_sha256 if record else None,
        "blockchain_checksum": record.external_checksum if record else None,
    }


def get_version(db: Session, ctx: AuthContext, capsule_id: uuid.UUID, version_number: int) -> dict:
    capsule, _ = _get_capsule(db, ctx, capsule_id)
    return version_out(db, capsule, _find_version(db, capsule, version_number))


def get_proof(db: Session, ctx: AuthContext, capsule_id: uuid.UUID, version_number: int,
              evidence_version_id: uuid.UUID) -> dict:
    capsule, incident = _get_capsule(db, ctx, capsule_id)
    version = _find_version(db, capsule, version_number)
    tree = _validated_manifest_tree(capsule, version, incident)
    try:
        proof = tree.proof(str(evidence_version_id))
    except KeyError as exc:
        raise NotFound("Evidence version is not part of this Capsule version.") from exc
    leaf = next(v for v in tree.leaves if v["evidenceVersionId"] == str(evidence_version_id))
    return {"capsule_id": capsule.id, "version_number": version.version_number,
            "merkle_root": version.merkle_root, "leaf": leaf, "proof": proof,
            "proof_valid": verify_proof(leaf, proof, version.merkle_root)}


def _snapshot_checks(db: Session, capsule: EvidenceCapsule, incident: Incident,
                     version: EvidenceCapsuleVersion, storage: Storage) -> tuple[Optional[MerkleTree], list[str]]:
    findings: list[str] = []
    manifest = version.manifest_json
    if not isinstance(manifest, dict) or not isinstance(manifest.get("items"), list):
        return None, ["capsule_manifest_invalid"]
    items = manifest["items"]
    if len(items) < 1 or len(items) > MAX_CAPSULE_ITEMS:
        findings.append("capsule_evidence_count_invalid")
    try:
        manifest_hash = hashlib.sha256(canonical_json(manifest)).hexdigest()
    except (TypeError, ValueError):
        return None, [*findings, "capsule_manifest_not_canonicalizable"]
    if manifest_hash != version.manifest_sha256:
        findings.append("capsule_manifest_sha256_mismatch")
    expected_fields = {
        "schema": MANIFEST_SCHEMA, "capsuleId": str(capsule.id),
        "incidentReference": incident.reference, "version": version.version_number,
        "merkleAlgorithm": ALGORITHM, "merkleRoot": version.merkle_root,
        "evidenceCount": version.evidence_count,
    }
    if any(manifest.get(key) != value for key, value in expected_fields.items()):
        findings.append("capsule_manifest_claim_mismatch")
    if version.merkle_algorithm != ALGORITHM or len(items) != version.evidence_count:
        findings.append("capsule_version_metadata_mismatch")

    leaves: list[dict] = []
    leaf_ids: list[str] = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("leaf"), dict):
            findings.append("capsule_manifest_item_invalid")
            continue
        leaf = item["leaf"]
        identity = leaf.get("evidenceVersionId")
        try:
            computed_leaf_hash = hash_leaf(leaf)
        except (TypeError, ValueError):
            findings.append("capsule_leaf_not_canonicalizable")
            continue
        if item.get("leafHash") != computed_leaf_hash:
            findings.append("capsule_leaf_hash_mismatch")
        if not isinstance(identity, str):
            findings.append("capsule_leaf_identity_invalid")
            continue
        leaves.append(leaf)
        leaf_ids.append(identity)

    try:
        tree = build_tree(leaves)
    except (TypeError, ValueError):
        return None, [*findings, "capsule_merkle_tree_invalid"]
    if tree.root != version.merkle_root:
        findings.append("capsule_merkle_root_mismatch")
    if manifest.get("merkleRoot") != tree.root:
        findings.append("capsule_manifest_root_mismatch")
    if leaf_ids != sorted(leaf_ids):
        findings.append("capsule_manifest_order_mismatch")

    version_ids: list[uuid.UUID] = []
    for identity in leaf_ids:
        try:
            version_ids.append(uuid.UUID(identity))
        except (ValueError, AttributeError):
            findings.append("capsule_leaf_identity_invalid")
    actual: dict[uuid.UUID, tuple[EvidenceVersion, Evidence]] = {}
    if version_ids:
        rows = db.execute(
            select(EvidenceVersion, Evidence).join(Evidence, Evidence.id == EvidenceVersion.evidence_id)
            .where(EvidenceVersion.id.in_(set(version_ids)), Evidence.incident_id == incident.id,
                   Evidence.owner_organization_id == capsule.organization_id)
        ).all()
        actual = {stored.id: (stored, evidence) for stored, evidence in rows}
    for leaf in leaves:
        try:
            version_id = uuid.UUID(leaf["evidenceVersionId"])
        except (KeyError, ValueError, AttributeError):
            continue
        pair = actual.get(version_id)
        if pair is None:
            findings.append("capsule_evidence_reference_missing")
            continue
        stored, evidence = pair
        expected = _leaf(incident, capsule.id, evidence, stored)
        if leaf != expected:
            findings.append("capsule_evidence_metadata_mismatch")
        try:
            path = storage.path_for(stored.storage_key)
        except ValueError:
            findings.append("capsule_storage_key_invalid")
            continue
        if not path.is_file():
            findings.append("capsule_stored_evidence_missing")
            continue
        digest = hashlib.sha256()
        try:
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
        except OSError:
            findings.append("capsule_stored_evidence_unreadable")
            continue
        if digest.hexdigest() != stored.sha256:
            findings.append("capsule_stored_evidence_hash_mismatch")
    return tree, list(dict.fromkeys(findings))


def verify_capsule(db: Session, storage: Storage, ctx: AuthContext,
                   client: Optional[CompellioClient], capsule_id: uuid.UUID,
                   version_number: int) -> dict:
    capsule, incident = _get_capsule(db, ctx, capsule_id)
    version = _find_version(db, capsule, version_number)
    tree, findings = _snapshot_checks(db, capsule, incident, version, storage)
    record = db.scalar(select(RegistryRecord).where(RegistryRecord.subject_type == "capsule_version",
                                                   RegistryRecord.subject_id == version.id,
                                                   RegistryRecord.organization_id == ctx.org_id))
    if record is not None:
        reference = record.payload.get("reference") if isinstance(record.payload, dict) else None
        registry_capsule = record.payload.get("capsule") if isinstance(record.payload, dict) else None
        capsule_claim = payloads.capsule_claims(record.payload)
        if (capsule_claim != (str(capsule.id), version.version_number, version.merkle_root,
                              version.manifest_sha256, str(record.id))
                or not isinstance(reference, dict)
                or not isinstance(registry_capsule, dict)
                or reference.get("incidentReference") != incident.reference
                or reference.get("organizationId") != str(ctx.org_id)
                or registry_capsule.get("evidenceCount") != version.evidence_count):
            findings.append("registry_payload_claim_mismatch")
    observation = observe_registry(db, record, client)
    anchors, anchor_source = fetch_anchors(db, client, incident.id)
    chain = verify_incident_chain(db, incident.id, anchors)
    seal_event = db.scalar(select(EvidenceEvent).where(
        EvidenceEvent.incident_id == incident.id, EvidenceEvent.object_type == "evidence_capsule_version",
        EvidenceEvent.object_id == str(version.id), EvidenceEvent.event_type == "capsule.sealed"))
    if not chain.ok:
        findings.append("incident_history_chain_broken")
    if anchor_source == "invalid":
        findings.append("incident_history_anchor_invalid")
    anchored_seq = max((seq for seq, _ in anchors), default=0)
    seal_anchored = seal_event is not None and anchored_seq >= seal_event.seq
    if seal_event is None:
        findings.append("capsule_seal_event_missing")

    if observation.payload_check == "mismatch":
        findings.append("registry_tar_payload_checksum_mismatch")
    if observation.blockchain_check == "mismatch":
        findings.append("blockchain_tar_checksum_mismatch")
    if tree is None:
        findings.append("capsule_tree_unavailable")
    findings = list(dict.fromkeys(findings))

    mismatch = bool(findings)
    if mismatch:
        outcome = "INTEGRITY_COMPROMISED"
    elif (observation.state in (RegistryState.UNAVAILABLE, RegistryState.NOT_CONFIGURED)
          or anchor_source == "unavailable"):
        outcome = "REGISTRY_UNAVAILABLE"
    elif (observation.state is not RegistryState.DATA_RETURNED or observation.payload_check != "match"
          or observation.blockchain_check != "match" or not seal_anchored):
        outcome = "VERIFICATION_INCOMPLETE"
    else:
        outcome = "VERIFIED"

    result = {
        "outcome": outcome,
        "capsule_id": capsule.id,
        "version_id": version.id,
        "version_number": version.version_number,
        "evidence_count": version.evidence_count,
        "document_integrity": "match" if tree is not None and not any(
            finding.startswith("capsule_stored_evidence") or finding.startswith("capsule_evidence_")
            or finding == "capsule_storage_key_invalid" for finding in findings) else "not_confirmed",
        "capsule_integrity": "match" if tree is not None and not any(
            finding.startswith("capsule_manifest") or finding.startswith("capsule_merkle")
            or finding.startswith("capsule_leaf") or finding == "capsule_version_metadata_mismatch"
            for finding in findings) else "not_confirmed",
        "manifest_sha256": version.manifest_sha256,
        "merkle_algorithm": version.merkle_algorithm,
        "merkle_root": version.merkle_root,
        "registry_payload_sha256": observation.payload_sha256,
        "tar_payload_sha256": record.payload_sha256 if record else None,
        "registry_checksum": observation.registry_checksum,
        "blockchain_checksum": observation.blockchain_checksum,
        "registry_payload_check": observation.payload_check,
        "blockchain_check": observation.blockchain_check,
        "tar_id": observation.tar_id,
        "tar_version": observation.tar_version,
        "registry_state": observation.state.value,
        "registry_status": record.status if record else "not_queued",
        "history_integrity": chain.as_dict(),
        "history_anchor_status": anchor_source,
        "history_anchor_covers_seal": seal_anchored,
        "findings": findings,
        "verified_at": utcnow(),
    }
    record_incident_event(db, incident.id, event_type="capsule.verification_performed", actor_user_id=ctx.user.id,
                          organization_id=ctx.org_id, object_type="evidence_capsule_version", object_id=version.id,
                          payload={"capsule_id": capsule.id, "version": version.version_number,
                                   "outcome": outcome, "merkle_root": version.merkle_root}, visibility="owner")
    record_audit(db, org_id=ctx.org_id, actor_user_id=ctx.user.id, event_type="capsule.verification_performed",
                 object_type="evidence_capsule_version", object_id=version.id, ip=ctx.ip,
                 payload={"outcome": outcome, "capsule_id": capsule.id, "version": version.version_number})
    db.commit()
    return result
