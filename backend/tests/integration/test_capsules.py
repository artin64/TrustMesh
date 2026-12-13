import uuid

from sqlalchemy import select

from app.core.config import get_settings
from app.core.db import get_session_factory
from app.core.merkle import ALGORITHM
from app.core.storage import Storage
from app.models import EvidenceVersion


def create_capsule(actor, incident_id, title="Ransomware evidence bundle"):
    response = actor.c.post(f"/api/incidents/{incident_id}/capsules",
                            json={"title": title, "description": "Internal forensic collection"})
    assert response.status_code == 201, response.text
    return response.json()


def add_item(actor, capsule_id, evidence_version_id):
    return actor.c.post(f"/api/capsules/{capsule_id}/items",
                        json={"evidence_version_id": evidence_version_id})


def test_capsule_seal_builds_manifest_merkle_proof_and_registry_commitment(flow, registry, outbox):
    capsule = create_capsule(flow.a, flow.incident_id)
    version_id = flow.evidence["latest_version"]["id"]
    added = add_item(flow.a, capsule["id"], version_id)
    assert added.status_code == 200 and len(added.json()["draft_items"]) == 1

    sealed = flow.a.c.post(f"/api/capsules/{capsule['id']}/seal")
    assert sealed.status_code == 200, sealed.text
    version = sealed.json()
    assert version["version_number"] == 1
    assert version["merkle_algorithm"] == ALGORITHM
    assert version["evidence_count"] == 1
    assert version["manifest"]["items"][0]["leaf"]["sha256"] == flow.evidence["latest_version"]["sha256"]
    assert "original_filename" not in str(version["manifest"])
    assert version["registry"]["status"] == "pending"
    assert outbox(registry) > 0

    proof = flow.a.c.get(
        f"/api/capsules/{capsule['id']}/versions/1/proof/{version_id}"
    )
    assert proof.status_code == 200 and proof.json()["proof_valid"] is True
    assert proof.json()["merkle_root"] == version["merkle_root"]

    verified = flow.a.c.post(f"/api/capsules/{capsule['id']}/versions/1/verify")
    assert verified.status_code == 200, verified.text
    result = verified.json()
    assert result["outcome"] == "VERIFIED"
    assert result["document_integrity"] == result["capsule_integrity"] == "match"
    assert result["registry_payload_check"] == result["blockchain_check"] == "match"
    assert result["history_anchor_covers_seal"] is True
    assert result["tar_id"] and result["tar_version"] == 1
    assert result["registry_checksum"] == result["blockchain_checksum"]


def test_capsule_versions_are_additive_and_sealed_membership_cannot_be_edited(flow, registry, outbox):
    capsule = create_capsule(flow.a, flow.incident_id)
    first_id = flow.evidence["latest_version"]["id"]
    assert add_item(flow.a, capsule["id"], first_id).status_code == 200
    v1 = flow.a.c.post(f"/api/capsules/{capsule['id']}/seal").json()
    root_v1 = v1["merkle_root"]
    assert add_item(flow.a, capsule["id"], flow.private["latest_version"]["id"]).status_code == 409
    assert flow.a.c.post(f"/api/capsules/{capsule['id']}/seal").status_code == 409

    assert outbox(registry) > 0
    draft = flow.a.c.post(f"/api/capsules/{capsule['id']}/draft")
    assert draft.status_code == 200 and draft.json()["status"] == "draft"
    assert len(draft.json()["draft_items"]) == 1
    assert add_item(flow.a, capsule["id"], flow.private["latest_version"]["id"]).status_code == 200
    v2 = flow.a.c.post(f"/api/capsules/{capsule['id']}/seal")
    assert v2.status_code == 200, v2.text
    assert v2.json()["version_number"] == 2
    assert v2.json()["merkle_root"] != root_v1
    assert v2.json()["manifest"]["evidenceCount"] == 2

    historical = flow.a.c.get(f"/api/capsules/{capsule['id']}/versions/1")
    assert historical.status_code == 200
    assert historical.json()["merkle_root"] == root_v1
    assert historical.json()["manifest"]["evidenceCount"] == 1


def test_capsule_authorization_is_scoped_to_the_owning_organization(flow):
    capsule = create_capsule(flow.a, flow.incident_id)
    foreign_read = flow.b.c.get(f"/api/capsules/{capsule['id']}")
    foreign_item = add_item(flow.b, capsule["id"], flow.evidence["latest_version"]["id"])
    assert foreign_read.status_code == 404
    assert foreign_item.status_code == 404

    recipient_capsule = create_capsule(flow.b, flow.incident_id, "Recipient collection")
    foreign_evidence = add_item(flow.b, recipient_capsule["id"], flow.evidence["latest_version"]["id"])
    assert foreign_evidence.status_code == 404


def test_empty_capsules_cannot_be_sealed(flow):
    capsule = create_capsule(flow.a, flow.incident_id)
    response = flow.a.c.post(f"/api/capsules/{capsule['id']}/seal")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "capsule_empty"


def test_capsule_verification_detects_changed_bytes_at_rest(flow, registry, outbox):
    capsule = create_capsule(flow.a, flow.incident_id)
    version_id = flow.evidence["latest_version"]["id"]
    assert add_item(flow.a, capsule["id"], version_id).status_code == 200
    sealed = flow.a.c.post(f"/api/capsules/{capsule['id']}/seal").json()
    outbox(registry)

    with get_session_factory()() as db:
        stored = db.scalar(select(EvidenceVersion).where(EvidenceVersion.id == uuid.UUID(version_id)))
        path = Storage(get_settings().storage_dir).path_for(stored.storage_key)
        original = path.read_bytes()
        path.write_bytes(original + b"tampered at rest")
    try:
        response = flow.a.c.post(f"/api/capsules/{capsule['id']}/versions/{sealed['version_number']}/verify")
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["outcome"] == "INTEGRITY_COMPROMISED"
        assert result["document_integrity"] == "not_confirmed"
        assert "capsule_stored_evidence_hash_mismatch" in result["findings"]
    finally:
        path.write_bytes(original)


def test_document_merkle_manifest_tar_and_chain_values_are_distinct(flow, registry, outbox):
    capsule = create_capsule(flow.a, flow.incident_id)
    version_id = flow.evidence["latest_version"]["id"]
    add_item(flow.a, capsule["id"], version_id)
    add_item(flow.a, capsule["id"], flow.private["latest_version"]["id"])
    version = flow.a.c.post(f"/api/capsules/{capsule['id']}/seal").json()
    outbox(registry)
    result = flow.a.c.post(f"/api/capsules/{capsule['id']}/versions/1/verify").json()
    document_hash = version["manifest"]["items"][0]["leaf"]["sha256"]
    leaf_hash = version["manifest"]["items"][0]["leafHash"]
    payload_hash = result["tar_payload_sha256"]
    conceptual_values = {
        "document_sha256": document_hash,
        "leaf_hash": leaf_hash,
        "merkle_root": version["merkle_root"],
        "manifest_sha256": version["manifest_sha256"],
        "tar_payload_sha256": payload_hash,
    }
    commitments = list(conceptual_values.items())
    collisions = [(left, right) for index, (left, value) in enumerate(commitments)
                  for right, other_value in commitments[index + 1:] if value == other_value]
    assert not collisions, f"conceptually distinct commitments unexpectedly collided: {collisions}"
    assert result["registry_checksum"] == result["blockchain_checksum"] == "0x" + payload_hash
