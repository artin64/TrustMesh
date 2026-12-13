import copy
import hashlib
import uuid
from datetime import timedelta
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.canonical import canonical_json
from app.core.db import get_session_factory
from app.core.clock import utcnow
from app.integrations.compellio import Delivery, RegistryError
from app.modules.handovers.signatures import encode_bytes, key_id
from app.models import AuditLog, OrganizationSigningKey, OrganizationSigningKeyChallenge, RegistryRecord, User
from app.modules.audit.service import verify_audit_chain
from scripts.verify_handover_bundle import verify_bundle


def _registered_key(actor):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    challenge_response = actor.c.post("/api/organizations/current/signing-keys/challenges", json={
        "public_key": encode_bytes(public), "display_name": "Integration test signer",
    })
    assert challenge_response.status_code == 201, challenge_response.text
    challenge = challenge_response.json()
    signature = encode_bytes(private.sign(canonical_json(challenge["challenge"])))
    response = actor.c.post(
        f"/api/organizations/current/signing-keys/challenges/{challenge['challenge_id']}/verify",
        json={"signature": signature},
    )
    assert response.status_code == 201, response.text
    return private, response.json()


def test_signing_key_registration_requires_bound_single_use_proof(flow):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    response = flow.a.c.post("/api/organizations/current/signing-keys/challenges", json={
        "public_key": encode_bytes(public), "display_name": "PoP test key",
    })
    assert response.status_code == 201, response.text
    challenge = response.json()
    payload = challenge["challenge"]
    assert payload["schemaVersion"] == "trustmesh-key-registration-challenge-v1"
    assert payload["organizationId"] == str(flow.a.org_id)
    assert payload["operation"] == "register-signing-key"
    assert payload["publicKeyFingerprint"].endswith(hashlib.sha256(public).hexdigest())
    assert payload["nonce"] and payload["expiresAt"] == challenge["expires_at"]
    assert flow.a.c.get("/api/organizations/current/signing-keys").json()["items"] == []

    signature = encode_bytes(private.sign(canonical_json(payload)))
    wrong_org = flow.b.c.post(
        f"/api/organizations/current/signing-keys/challenges/{challenge['challenge_id']}/verify",
        json={"signature": signature},
    )
    assert wrong_org.status_code == 404
    registered = flow.a.c.post(
        f"/api/organizations/current/signing-keys/challenges/{challenge['challenge_id']}/verify",
        json={"signature": signature},
    )
    assert registered.status_code == 201, registered.text
    key = registered.json()
    assert key["status"] == "active"
    assert key["key_id"] == payload["publicKeyFingerprint"]
    assert key["proof_of_possession_verified_at"] is not None
    replay = flow.a.c.post(
        f"/api/organizations/current/signing-keys/challenges/{challenge['challenge_id']}/verify",
        json={"signature": signature},
    )
    assert replay.status_code == 409
    assert replay.json()["error"]["code"] == "signing_key_challenge_used"


def test_signing_key_challenge_audit_accepts_full_namespaced_key_id(flow):
    public = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    challenge = flow.a.c.post("/api/organizations/current/signing-keys/challenges", json={
        "public_key": encode_bytes(public), "display_name": "Long audit object id regression",
    })
    assert challenge.status_code == 201, challenge.text
    key_id_value = challenge.json()["challenge"]["publicKeyFingerprint"]
    assert len(key_id_value) > 64

    db = get_session_factory()()
    try:
        event = db.scalar(select(AuditLog).where(
            AuditLog.event_type == "organization.signing_key_proof_requested",
            AuditLog.object_id == key_id_value,
        ))
        assert event is not None
        assert len(event.object_id) > 64
        assert verify_audit_chain(db, flow.a.org_id).ok
    finally:
        db.close()


def test_invalid_signing_key_proof_consumes_challenge(flow):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    created = flow.a.c.post("/api/organizations/current/signing-keys/challenges", json={
        "public_key": encode_bytes(public), "display_name": "Invalid proof test",
    }).json()
    wrong_key = Ed25519PrivateKey.generate()
    bad_signature = encode_bytes(wrong_key.sign(canonical_json(created["challenge"])))
    path = f"/api/organizations/current/signing-keys/challenges/{created['challenge_id']}/verify"
    rejected = flow.a.c.post(path, json={"signature": bad_signature})
    assert rejected.status_code == 422
    assert rejected.json()["error"]["code"] == "signing_key_proof_invalid"
    correct_signature = encode_bytes(private.sign(canonical_json(created["challenge"])))
    replay = flow.a.c.post(path, json={"signature": correct_signature})
    assert replay.status_code == 409
    assert replay.json()["error"]["code"] == "signing_key_challenge_used"
    assert flow.a.c.get("/api/organizations/current/signing-keys").json()["items"] == []


def test_legacy_active_key_must_be_reproved_and_proof_timestamp_is_immutable(flow, registry, outbox):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    db = get_session_factory()()
    try:
        user = db.scalar(select(User).where(User.email == flow.a.email))
        legacy = OrganizationSigningKey(
            id=uuid.uuid4(), organization_id=uuid.UUID(flow.a.org_id), key_id=key_id(public),
            algorithm="Ed25519", public_key=encode_bytes(public), display_name="Pre-proof key",
            status="active", registered_by_user_id=user.id, created_at=utcnow(),
        )
        db.add(legacy)
        db.commit()
        original_created_at = legacy.created_at
    finally:
        db.close()

    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    blocked = _create_handover(flow, capsule_id, capsule_version, {"key_id": key_id(public)})
    assert blocked.status_code == 422
    assert blocked.json()["error"]["code"] == "sender_key_unavailable"

    challenge = flow.a.c.post("/api/organizations/current/signing-keys/challenges", json={
        "public_key": encode_bytes(public), "display_name": "Ignored replacement label",
    })
    assert challenge.status_code == 201, challenge.text
    body = challenge.json()
    signature = encode_bytes(private.sign(canonical_json(body["challenge"])))
    verified = flow.a.c.post(
        f"/api/organizations/current/signing-keys/challenges/{body['challenge_id']}/verify",
        json={"signature": signature},
    )
    assert verified.status_code == 201, verified.text
    assert verified.json()["key_id"] == key_id(public)
    assert verified.json()["display_name"] == "Pre-proof key"
    assert verified.json()["proof_of_possession_verified_at"] is not None
    allowed = _create_handover(flow, capsule_id, capsule_version, verified.json())
    assert allowed.status_code == 201, allowed.text

    db = get_session_factory()()
    try:
        row = db.scalar(select(OrganizationSigningKey).where(OrganizationSigningKey.key_id == key_id(public)))
        assert row.created_at == original_created_at
        verified_at = row.proof_of_possession_verified_at
        row.proof_of_possession_verified_at = utcnow() + timedelta(minutes=1)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
        else:
            raise AssertionError("proof-of-possession verification timestamp must be immutable")
        row = db.scalar(select(OrganizationSigningKey).where(OrganizationSigningKey.key_id == key_id(public)))
        assert row.proof_of_possession_verified_at == verified_at
    finally:
        db.close()


def test_expired_signing_key_challenge_cannot_register_key(flow):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    created = flow.a.c.post("/api/organizations/current/signing-keys/challenges", json={
        "public_key": encode_bytes(public), "display_name": "Expired proof test",
    }).json()
    db = get_session_factory()()
    try:
        challenge = db.get(OrganizationSigningKeyChallenge, uuid.UUID(created["challenge_id"]))
        challenge.expires_at = utcnow()
        db.commit()
    finally:
        db.close()
    signature = encode_bytes(private.sign(canonical_json(created["challenge"])))
    response = flow.a.c.post(
        f"/api/organizations/current/signing-keys/challenges/{created['challenge_id']}/verify",
        json={"signature": signature},
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "signing_key_challenge_expired"
    assert flow.a.c.get("/api/organizations/current/signing-keys").json()["items"] == []


def _sealed_capsule(flow, registry, outbox):
    created = flow.a.c.post(f"/api/incidents/{flow.incident_id}/capsules",
                            json={"title": "Signed transfer capsule", "description": "Test fixture"})
    assert created.status_code == 201, created.text
    capsule_id = created.json()["id"]
    added = flow.a.c.post(f"/api/capsules/{capsule_id}/items",
                          json={"evidence_version_id": flow.evidence["latest_version"]["id"]})
    assert added.status_code == 200, added.text
    sealed = flow.a.c.post(f"/api/capsules/{capsule_id}/seal")
    assert sealed.status_code == 200, sealed.text
    outbox(registry)
    return capsule_id, sealed.json()


def _create_handover(flow, capsule_id, version, key, *, idempotency_key=None):
    return flow.a.c.post(
        f"/api/capsules/{capsule_id}/versions/{version['version_number']}/handovers",
        json={"receiver_organization_id": flow.b.org_id, "sender_key_id": key["key_id"],
              "idempotency_key": str(idempotency_key or uuid.uuid4())},
    )


def _received_file_checks(flow, package, *, tamper_version_id=None):
    checks = []
    for item in package["items"]:
        response = flow.b.c.get(item["download_url"])
        version_id = item["leaf"]["evidenceVersionId"]
        if response.status_code == 200:
            received = response.content
            if version_id == tamper_version_id:
                received += b"changed after receipt"
            checks.append({"evidence_version_id": version_id,
                           "sha256": hashlib.sha256(received).hexdigest(), "size_bytes": len(received)})
        else:
            checks.append({"evidence_version_id": version_id, "error_code": "download_failed"})
    return checks


def test_signed_handover_requires_exact_registered_capsule_anchor_and_round_trips(flow, registry, outbox):
    private, key = _registered_key(flow.a)
    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    idempotency_key = uuid.uuid4()
    draft_response = _create_handover(flow, capsule_id, capsule_version, key, idempotency_key=idempotency_key)
    assert draft_response.status_code == 201, draft_response.text
    draft = draft_response.json()
    assert draft["status"] == "draft"
    assert draft["capsule_anchor"]["state"] == "data_returned"
    assert draft["commitment_anchor"] is None

    retry = _create_handover(flow, capsule_id, capsule_version, key, idempotency_key=idempotency_key)
    assert retry.status_code == 201 and retry.json()["id"] == draft["id"]
    assert retry.json()["commitment"]["nonce"] == draft["commitment"]["nonce"]

    signature = encode_bytes(private.sign(canonical_json(draft["commitment"])))
    signed = flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature", json={"signature": signature})
    assert signed.status_code == 200, signed.text
    assert signed.json()["status"] == "pending_registry"
    assert signed.json()["signature"]["value"] == signature
    retry_signature = flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature",
                                    json={"signature": signature})
    assert retry_signature.status_code == 200 and retry_signature.json()["id"] == draft["id"]
    assert outbox(registry) > 0

    received = flow.b.c.get(f"/api/handovers/{draft['id']}")
    assert received.status_code == 200, received.text
    result = received.json()
    assert result["status"] == "pending_acknowledgment"
    assert result["commitment_anchor"]["state"] == "data_returned"
    assert result["commitment_anchor"]["payload_check"] == "match"
    assert result["commitment_anchor"]["blockchain_check"] == "match"
    assert result["commitment"]["manifestSha256"] == capsule_version["manifest_sha256"]
    assert flow.c.c.get(f"/api/handovers/{draft['id']}").status_code == 404

    sender_dashboard = flow.a.c.get("/api/dashboard").json()["handovers"]
    receiver_dashboard = flow.b.c.get("/api/dashboard").json()["handovers"]
    unrelated_dashboard = flow.c.c.get("/api/dashboard").json()["handovers"]
    assert sender_dashboard["total"] == sender_dashboard["outgoing"] == 1
    assert sender_dashboard["signed_commitments"] == 1
    assert sender_dashboard["incoming"] == sender_dashboard["awaiting_receiver"] == 0
    assert sender_dashboard["by_status"]["pending_acknowledgment"] == 1
    assert any(event["event_type"] == "handover.commitment_anchored"
               for event in flow.a.c.get("/api/dashboard").json()["recent_exchange_activity"])
    assert receiver_dashboard["total"] == receiver_dashboard["incoming"] == 1
    assert receiver_dashboard["outgoing"] == 0
    assert receiver_dashboard["signed_commitments"] == 0
    assert receiver_dashboard["awaiting_receiver"] == 1
    assert receiver_dashboard["by_status"]["pending_acknowledgment"] == 1
    assert any(event["event_type"] == "handover.commitment_anchored"
               for event in flow.b.c.get("/api/dashboard").json()["recent_exchange_activity"])
    assert unrelated_dashboard["total"] == 0
    assert flow.c.c.get("/api/dashboard").json()["recent_exchange_activity"] == []


def test_bad_signature_does_not_queue_registry_record(flow, registry, outbox):
    private, key = _registered_key(flow.a)
    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    draft = _create_handover(flow, capsule_id, capsule_version, key).json()
    modified = dict(draft["commitment"], receiverOrganizationId=str(flow.c.org_id))
    invalid_signature = encode_bytes(private.sign(canonical_json(modified)))
    response = flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature",
                             json={"signature": invalid_signature})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "sender_signature_invalid"
    assert flow.a.c.get(f"/api/handovers/{draft['id']}").json()["status"] == "draft"


def test_revoked_signing_key_cannot_sign_existing_draft(flow, registry, outbox):
    private, key = _registered_key(flow.a)
    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    draft = _create_handover(flow, capsule_id, capsule_version, key).json()
    revoked = flow.a.c.post(f"/api/organizations/current/signing-keys/{key['key_id']}/revoke")
    assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"
    signature = encode_bytes(private.sign(canonical_json(draft["commitment"])))
    response = flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature", json={"signature": signature})
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "sender_key_unavailable"


def test_revoked_signing_key_timestamp_is_immutable(flow):
    _, key = _registered_key(flow.a)
    revoked = flow.a.c.post(f"/api/organizations/current/signing-keys/{key['key_id']}/revoke")
    assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"

    with get_session_factory()() as db:
        row = db.scalar(select(OrganizationSigningKey).where(OrganizationSigningKey.key_id == key["key_id"]))
        original = row.revoked_at
        assert original is not None
        row.revoked_at = original + timedelta(seconds=1)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
        else:
            raise AssertionError("a revoked signing key's revocation timestamp must be immutable")

        row = db.scalar(select(OrganizationSigningKey).where(OrganizationSigningKey.key_id == key["key_id"]))
        assert row.revoked_at == original


def test_registry_commitment_mismatch_never_advances_to_receiver_acknowledgment(flow, registry, outbox):
    private, key = _registered_key(flow.a)
    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    draft = _create_handover(flow, capsule_id, capsule_version, key).json()
    signature = encode_bytes(private.sign(canonical_json(draft["commitment"])))
    signed = flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature", json={"signature": signature})
    assert signed.status_code == 200
    outbox(registry)

    records = flow.a.c.get("/api/registry/records").json()["items"]
    commitment = next(row for row in records if row["subject_type"] == "handover_commitment")
    registry.tars[commitment["external_id"]]["data"]["commitment"]["merkleRoot"] = "0" * 64

    received = flow.b.c.get(f"/api/handovers/{draft['id']}")
    assert received.status_code == 200, received.text
    assert received.json()["status"] == "verification_incomplete"
    assert received.json()["commitment_anchor"]["payload_check"] == "mismatch"


def test_local_registry_payload_drift_is_detected_before_receiver_stage(flow, registry, outbox):
    private, key = _registered_key(flow.a)
    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    draft = _create_handover(flow, capsule_id, capsule_version, key).json()
    signature = encode_bytes(private.sign(canonical_json(draft["commitment"])))
    assert flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature",
                         json={"signature": signature}).status_code == 200
    outbox(registry)
    with get_session_factory()() as db:
        record = db.scalar(select(RegistryRecord).where(
            RegistryRecord.subject_type == "handover_commitment",
            RegistryRecord.subject_id == uuid.UUID(draft["id"])))
        changed = copy.deepcopy(record.payload)
        changed["commitment"]["nonce"] = "local-database-drift"
        record.payload = changed
        db.commit()

    received = flow.b.c.get(f"/api/handovers/{draft['id']}")
    assert received.status_code == 200
    assert received.json()["status"] == "verification_incomplete"
    assert received.json()["commitment_anchor"]["payload_check"] == "mismatch"


def test_capsule_anchor_is_rechecked_before_signing_and_before_receiver_stage(flow, registry, outbox):
    private, key = _registered_key(flow.a)
    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    draft = _create_handover(flow, capsule_id, capsule_version, key).json()
    capsule_anchor = draft["capsule_anchor"]
    capsule_tar = registry.tars[capsule_anchor["tar_id"]]
    original_data = copy.deepcopy(capsule_tar["data"])
    capsule_tar["data"]["manifestSha256"] = "f" * 64
    signature = encode_bytes(private.sign(canonical_json(draft["commitment"])))

    refused = flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature", json={"signature": signature})
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "capsule_anchor_invalid"
    assert flow.a.c.get(f"/api/handovers/{draft['id']}").json()["status"] == "draft"

    capsule_tar["data"] = original_data
    signed = flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature", json={"signature": signature})
    assert signed.status_code == 200, signed.text
    outbox(registry)
    capsule_tar["data"]["manifestSha256"] = "e" * 64
    received = flow.b.c.get(f"/api/handovers/{draft['id']}")
    assert received.status_code == 200
    assert received.json()["status"] == "verification_incomplete"
    assert received.json()["capsule_anchor"]["payload_check"] == "mismatch"


def test_receiver_recomputes_downloaded_files_signs_receipt_and_waits_for_registry(flow, registry, outbox):
    sender_private, sender_key = _registered_key(flow.a)
    receiver_private, receiver_key = _registered_key(flow.b)
    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    draft = _create_handover(flow, capsule_id, capsule_version, sender_key).json()
    assert flow.c.c.get(f"/api/handovers/{draft['id']}").status_code == 404
    assert flow.c.c.get(f"/api/handovers/{draft['id']}/bundle").status_code == 404
    premature_receipt = flow.b.c.post(f"/api/handovers/{draft['id']}/receipt-signature",
                                      json={"signature": "A" * 86})
    assert premature_receipt.status_code == 409
    assert premature_receipt.json()["error"]["code"] == "handover_not_signable"
    sender_signature = encode_bytes(sender_private.sign(canonical_json(draft["commitment"])))
    signed = flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature",
                           json={"signature": sender_signature})
    assert signed.status_code == 200, signed.text
    outbox(registry)
    anchored = flow.b.c.get(f"/api/handovers/{draft['id']}").json()
    assert anchored["status"] == "pending_acknowledgment"

    package = flow.b.c.get(f"/api/handovers/{draft['id']}/package")
    assert package.status_code == 200, package.text
    checks = _received_file_checks(flow, package.json())
    verified = flow.b.c.post(f"/api/handovers/{draft['id']}/verification", json={
        "receiver_key_id": receiver_key["key_id"], "decision": "accepted", "files": checks,
    })
    assert verified.status_code == 200, verified.text
    receipt_payload = verified.json()["receipt_payload"]
    assert receipt_payload["outcome"] == "ACCEPTED"
    assert receipt_payload["senderRegistryTarId"] == anchored["commitment_anchor"]["tar_id"]
    receiver_signature = encode_bytes(receiver_private.sign(canonical_json(receipt_payload)))
    receipt = flow.b.c.post(f"/api/handovers/{draft['id']}/receipt-signature",
                            json={"signature": receiver_signature})
    assert receipt.status_code == 200, receipt.text
    assert receipt.json()["status"] == "receipt_pending_registry"
    assert receipt.json()["receiver_receipt"]["signature"]["value"] == receiver_signature
    retry_receipt = flow.b.c.post(f"/api/handovers/{draft['id']}/receipt-signature",
                                  json={"signature": receiver_signature})
    assert retry_receipt.status_code == 200, retry_receipt.text
    assert retry_receipt.json()["status"] == "receipt_pending_registry"
    assert outbox(registry) > 0
    with get_session_factory()() as db:
        receipt_records = db.scalars(select(RegistryRecord).where(
            RegistryRecord.subject_type == "handover_receipt",
            RegistryRecord.subject_id == uuid.UUID(draft["id"]),
        )).all()
        assert len(receipt_records) == 1

    accepted = flow.b.c.get(f"/api/handovers/{draft['id']}")
    assert accepted.status_code == 200, accepted.text
    result = accepted.json()
    assert result["status"] == "accepted"
    assert result["receipt_anchor"]["state"] == "data_returned"
    assert result["receipt_anchor"]["payload_check"] == "match"
    assert result["receipt_anchor"]["blockchain_check"] == "match"
    assert result["receiver_receipt"]["payload"]["handoverId"] == str(draft["id"])
    assert result["commitment"] == draft["commitment"]

    bundle = flow.b.c.get(f"/api/handovers/{draft['id']}/bundle")
    assert bundle.status_code == 200, bundle.text
    assert bundle.json()["schema"] == "trustmesh.handover-verification-bundle.v1"
    assert bundle.json()["registry_readbacks"]["receiver_receipt"]["state"] == "verified"
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as directory:
        artifact = Path(directory) / f"{bundle.json()['capsule']['items'][0]['leaf']['evidenceVersionId']}--report.pdf"
        artifact.write_bytes(flow.pdf)
        artifact.unlink()
        missing = verify_bundle(bundle.json(), Path(directory))
        assert missing["status"] == "INCOMPLETE", missing
        assert missing["checks"]["received_files"]["status"] == "incomplete"
        artifact.write_bytes(flow.pdf)
        offline = verify_bundle(bundle.json(), Path(directory))
        assert offline["status"] == "OFFLINE_PROOF_VALID", offline
        unsupported_commitment = copy.deepcopy(bundle.json())
        unsupported_commitment["handover"]["commitment"]["purpose"] = "trustmesh:other:v1"
        unsupported = verify_bundle(unsupported_commitment, Path(directory))
        assert unsupported["status"] == "FAILED", unsupported
        assert unsupported["checks"]["commitment_profile"]["status"] == "mismatch"

        changed_manifest = copy.deepcopy(bundle.json())
        changed_manifest["capsule"]["manifest"]["incidentReference"] = "substituted-reference"
        manifest_result = verify_bundle(changed_manifest, Path(directory))
        assert manifest_result["status"] == "FAILED", manifest_result
        assert manifest_result["checks"]["manifest_sha256"]["status"] == "mismatch"

        changed_root = copy.deepcopy(bundle.json())
        changed_root["capsule"]["merkle_root"] = "f" * 64
        root_result = verify_bundle(changed_root, Path(directory))
        assert root_result["status"] == "FAILED", root_result
        assert root_result["checks"]["merkle_tree"]["status"] == "mismatch"

        invalid_sender_signature = copy.deepcopy(bundle.json())
        invalid_sender_signature["handover"]["signature"]["value"] = "A" * 86
        sender_result = verify_bundle(invalid_sender_signature, Path(directory))
        assert sender_result["status"] == "FAILED", sender_result
        assert sender_result["checks"]["sender_signature"]["status"] == "mismatch"

        invalid_receiver_signature = copy.deepcopy(bundle.json())
        invalid_receiver_signature["handover"]["receiver_receipt"]["signature"]["value"] = "A" * 86
        receiver_result = verify_bundle(invalid_receiver_signature, Path(directory))
        assert receiver_result["status"] == "FAILED", receiver_result
        assert receiver_result["checks"]["receiver_receipt"]["signature"] == "mismatch"

        wrong_receipt_anchor = copy.deepcopy(bundle.json())
        receipt_payload = wrong_receipt_anchor["handover"]["receiver_receipt"]["payload"]
        receipt_payload["senderRegistryTarVersion"] += 1
        forged_receiver_signature = encode_bytes(receiver_private.sign(canonical_json(receipt_payload)))
        wrong_receipt_anchor["handover"]["receiver_receipt"]["signature"]["value"] = forged_receiver_signature
        receipt_readback = wrong_receipt_anchor["registry_readbacks"]["receiver_receipt"]
        receipt_tar = receipt_readback["registry_payload"]
        receipt_tar["receipt"] = copy.deepcopy(receipt_payload)
        receipt_tar["signature"]["value"] = forged_receiver_signature
        receipt_tar_checksum = "0x" + hashlib.sha256(canonical_json(receipt_tar)).hexdigest()
        receipt_readback.update({
            "registry_checksum": receipt_tar_checksum,
            "blockchain_checksum": receipt_tar_checksum,
            "payload_check": "match",
            "blockchain_check": "match",
        })
        mismatched_anchor = verify_bundle(wrong_receipt_anchor, Path(directory))
        assert mismatched_anchor["status"] == "FAILED", mismatched_anchor
        assert mismatched_anchor["checks"]["receiver_receipt"]["signature"] == "match"
        assert mismatched_anchor["checks"]["receiver_receipt"]["bindings"] == "match"
        assert mismatched_anchor["checks"]["registry_bundle_consistency"]["status"] == "match"
        assert mismatched_anchor["checks"]["receipt_anchor_references"]["anchors"][
            "sender_commitment"] == "mismatch"

        pending = copy.deepcopy(bundle.json())
        pending["handover"]["status"] = "pending_registry"
        pending["handover"]["signature"]["value"] = None
        pending["handover"]["receiver_verification"] = None
        pending["handover"]["receiver_receipt"] = None
        pending["registry_readbacks"]["sender_commitment"].update({
            "state": "pending", "registry_payload": None,
        })
        pending["registry_readbacks"]["receiver_receipt"] = None
        pending_result = verify_bundle(pending, Path(directory))
        assert pending_result["status"] == "PENDING", pending_result
        pending_live = verify_bundle(pending, Path(directory), registry)
        assert pending_live["status"] == "PENDING", pending_live
        assert pending_live["checks"]["live_registry_and_chain"]["sender_commitment"][
            "status"] == "incomplete"

        unexpected_dir = Path(directory) / "unlisted"
        unexpected_dir.mkdir()
        unexpected = unexpected_dir / "extra.txt"
        unexpected.write_text("not part of the capsule", encoding="utf-8")
        extra_file = verify_bundle(bundle.json(), Path(directory))
        assert extra_file["status"] == "FAILED", extra_file
        assert extra_file["checks"]["received_files"]["unexpected_files"] == ["unlisted/extra.txt"]
        unexpected.unlink()
        unexpected_dir.rmdir()
        live = verify_bundle(bundle.json(), Path(directory), registry)
        assert live["status"] == "VERIFIED", live
        artifact.write_bytes(flow.pdf + b"tampered")
        tampered = verify_bundle(bundle.json(), Path(directory), registry)
        assert tampered["status"] == "FAILED"
        assert tampered["checks"]["received_files"]["items"][0]["status"] == "mismatch"


def test_tampered_received_file_cannot_be_accepted_and_signed_rejection_is_anchored(flow, registry, outbox, tmp_path):
    sender_private, sender_key = _registered_key(flow.a)
    receiver_private, receiver_key = _registered_key(flow.b)
    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    draft = _create_handover(flow, capsule_id, capsule_version, sender_key).json()
    sender_signature = encode_bytes(sender_private.sign(canonical_json(draft["commitment"])))
    assert flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature",
                         json={"signature": sender_signature}).status_code == 200
    outbox(registry)
    package = flow.b.c.get(f"/api/handovers/{draft['id']}/package").json()
    changed_id = package["items"][0]["leaf"]["evidenceVersionId"]
    checks = _received_file_checks(flow, package, tamper_version_id=changed_id)
    attempted_accept = flow.b.c.post(f"/api/handovers/{draft['id']}/verification", json={
        "receiver_key_id": receiver_key["key_id"], "decision": "accepted", "files": checks,
    })
    assert attempted_accept.status_code == 422
    assert attempted_accept.json()["error"]["code"] == "receiver_verification_failed"
    assert changed_id in attempted_accept.json()["error"]["details"]

    rejected = flow.b.c.post(f"/api/handovers/{draft['id']}/verification", json={
        "receiver_key_id": receiver_key["key_id"], "decision": "rejected",
        "rejection_reason": "Received evidence bytes did not match.", "files": checks,
    })
    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["verification_summary"]["items"][0]["file_integrity"] == "mismatch"
    receipt_payload = rejected.json()["receipt_payload"]
    signature = encode_bytes(receiver_private.sign(canonical_json(receipt_payload)))
    assert flow.b.c.post(f"/api/handovers/{draft['id']}/receipt-signature",
                         json={"signature": signature}).status_code == 200
    assert flow.a.c.get(f"/api/handovers/{draft['id']}").json()["status"] == "receipt_pending_registry"
    outbox(registry)
    final = flow.b.c.get(f"/api/handovers/{draft['id']}").json()
    assert final["status"] == "rejected"
    assert final["commitment"] == draft["commitment"]
    bundle = flow.b.c.get(f"/api/handovers/{draft['id']}/bundle")
    assert bundle.status_code == 200, bundle.text
    version_id = bundle.json()["capsule"]["items"][0]["leaf"]["evidenceVersionId"]
    (tmp_path / f"{version_id}--report.pdf").write_bytes(flow.pdf + b"changed after receipt")
    audited = verify_bundle(bundle.json(), tmp_path, registry)
    assert audited["status"] == "REJECTED", audited
    assert audited["checks"]["received_files"]["status"] == "mismatch"


def test_receiver_cannot_sign_acceptance_when_registry_read_is_unavailable(flow, registry, outbox):
    sender_private, sender_key = _registered_key(flow.a)
    _, receiver_key = _registered_key(flow.b)
    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    draft = _create_handover(flow, capsule_id, capsule_version, sender_key).json()
    signature = encode_bytes(sender_private.sign(canonical_json(draft["commitment"])))
    assert flow.a.c.post(f"/api/handovers/{draft['id']}/commitment-signature",
                         json={"signature": signature}).status_code == 200
    outbox(registry)
    registry.fail_read = RegistryError("connection_failed", "registry down",
                                       delivery=Delivery.NOT_DELIVERED, retryable=True)
    package_attempt = flow.b.c.get(f"/api/handovers/{draft['id']}/package")
    assert package_attempt.status_code == 409
    challenge = flow.b.c.post(f"/api/handovers/{draft['id']}/verification", json={
        "receiver_key_id": receiver_key["key_id"], "decision": "accepted",
        "files": [{"evidence_version_id": "00000000-0000-0000-0000-000000000000",
                    "sha256": "0" * 64, "size_bytes": 0}],
    })
    assert challenge.status_code == 409
    assert challenge.json()["error"]["code"] == "handover_anchor_unavailable"
    assert flow.b.c.get(f"/api/handovers/{draft['id']}").json()["status"] == "pending_registry"


def test_sender_and_receiver_signatures_cannot_be_replayed_across_handovers(flow, registry, outbox):
    sender_private, sender_key = _registered_key(flow.a)
    receiver_private, receiver_key = _registered_key(flow.b)
    capsule_id, capsule_version = _sealed_capsule(flow, registry, outbox)
    first = _create_handover(flow, capsule_id, capsule_version, sender_key).json()
    second = _create_handover(flow, capsule_id, capsule_version, sender_key).json()
    assert first["id"] != second["id"]
    assert first["commitment"]["nonce"] != second["commitment"]["nonce"]

    first_sender_signature = encode_bytes(sender_private.sign(canonical_json(first["commitment"])))
    first_signed = flow.a.c.post(
        f"/api/handovers/{first['id']}/commitment-signature", json={"signature": first_sender_signature})
    assert first_signed.status_code == 200, first_signed.text
    sender_replay = flow.a.c.post(
        f"/api/handovers/{second['id']}/commitment-signature", json={"signature": first_sender_signature})
    assert sender_replay.status_code == 422, sender_replay.text
    assert sender_replay.json()["error"]["code"] == "sender_signature_invalid"
    second_sender_signature = encode_bytes(sender_private.sign(canonical_json(second["commitment"])))
    second_signed = flow.a.c.post(
        f"/api/handovers/{second['id']}/commitment-signature", json={"signature": second_sender_signature})
    assert second_signed.status_code == 200, second_signed.text
    assert outbox(registry) > 0

    verification_challenges = {}
    for handover in (first, second):
        package = flow.b.c.get(f"/api/handovers/{handover['id']}/package")
        assert package.status_code == 200, package.text
        checks = _received_file_checks(flow, package.json())
        verified = flow.b.c.post(f"/api/handovers/{handover['id']}/verification", json={
            "receiver_key_id": receiver_key["key_id"], "decision": "accepted", "files": checks,
        })
        assert verified.status_code == 200, verified.text
        verification_challenges[handover["id"]] = verified.json()

    first_receipt_payload = verification_challenges[first["id"]]["receipt_payload"]
    second_receipt_payload = verification_challenges[second["id"]]["receipt_payload"]
    first_receiver_signature = encode_bytes(receiver_private.sign(canonical_json(first_receipt_payload)))
    first_receipt = flow.b.c.post(
        f"/api/handovers/{first['id']}/receipt-signature", json={"signature": first_receiver_signature})
    assert first_receipt.status_code == 200, first_receipt.text

    receiver_replay = flow.b.c.post(
        f"/api/handovers/{second['id']}/receipt-signature", json={"signature": first_receiver_signature})
    assert receiver_replay.status_code == 422, receiver_replay.text
    assert receiver_replay.json()["error"]["code"] == "receiver_signature_invalid"
    assert flow.b.c.get(f"/api/handovers/{second['id']}").json()["status"] == "pending_acknowledgment"

    second_receiver_signature = encode_bytes(receiver_private.sign(canonical_json(second_receipt_payload)))
    second_receipt = flow.b.c.post(
        f"/api/handovers/{second['id']}/receipt-signature", json={"signature": second_receiver_signature})
    assert second_receipt.status_code == 200, second_receipt.text
    assert outbox(registry) > 0
    for handover in (first, second):
        final = flow.b.c.get(f"/api/handovers/{handover['id']}")
        assert final.status_code == 200, final.text
        assert final.json()["status"] == "accepted"
