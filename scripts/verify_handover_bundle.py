"""Independently verify a TrustMesh handover export and received evidence files.

Offline verification checks JCS signatures, the complete Capsule Merkle tree,
each inclusion proof, and the exact evidence file set (including unlisted
files). Add ``--live`` to read each Compellio TAR and its on-chain checksum
using the local Registry configuration.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.core.canonical import canonical_json, strict_json_loads  # noqa: E402
from app.core.merkle import ALGORITHM, build_tree, hash_leaf, verify_proof  # noqa: E402
from app.integrations.compellio import CompellioClient, RegistryError  # noqa: E402
from app.integrations.compellio.client import normalize_checksum  # noqa: E402
from app.modules.handovers.signatures import decode_key, key_id, verify_signature  # noqa: E402


def _read_json(path: Path) -> Any:
    return strict_json_loads(path.read_bytes())


def _file_for(directory: Optional[Path], version_id: str) -> Optional[Path]:
    if directory is None or not directory.is_dir():
        return None
    if not isinstance(version_id, str):
        return None
    try:
        if str(uuid.UUID(version_id)) != version_id:
            return None
    except (AttributeError, TypeError, ValueError):
        return None
    matches = sorted(path for path in directory.glob(version_id + "--*")
                     if path.is_file() and not path.is_symlink())
    if not matches:
        matches = sorted(path for path in directory.iterdir()
                         if path.is_file() and not path.is_symlink()
                         and (path.name == version_id or path.stem == version_id))
    return matches[0] if len(matches) == 1 else None


def _inventory_files(directory: Optional[Path]) -> list[Path]:
    """List package entries recursively without following links outside the package."""
    if directory is None or not directory.is_dir():
        return []
    return sorted(path for path in directory.rglob("*")
                  if path.is_symlink() or path.is_file())


def _signature_check(payload: Any, signed: Any, expected_key_id: Any) -> bool:
    if not isinstance(payload, dict) or not isinstance(signed, dict):
        return False
    if signed.get("algorithm") != "Ed25519":
        return False
    public_key, signature = signed.get("public_key"), signed.get("value")
    if not isinstance(public_key, str) or not isinstance(signature, str):
        return False
    try:
        return key_id(decode_key(public_key)) == expected_key_id == signed.get("key_id") \
            and verify_signature(public_key, signature, payload)
    except Exception:
        return False


def _supported_commitment(payload: Any) -> bool:
    required = {
        "schema", "purpose", "handoverId", "capsuleId", "capsuleVersion",
        "senderOrganizationId", "receiverOrganizationId", "manifestSha256",
        "merkleAlgorithm", "merkleRoot", "evidenceItemCount", "senderKeyId",
        "issuedAt", "nonce",
    }
    return (isinstance(payload, dict) and required.issubset(payload)
            and payload.get("schema") == "trustmesh.handover-commitment.v1"
            and payload.get("purpose") == "trustmesh:handover:v1"
            and payload.get("merkleAlgorithm") == ALGORITHM
            and isinstance(payload.get("evidenceItemCount"), int)
            and not isinstance(payload.get("evidenceItemCount"), bool)
            and payload["evidenceItemCount"] > 0)


def _supported_receipt(payload: Any) -> bool:
    required = {
        "schema", "purpose", "receiptId", "handoverId", "capsuleId", "capsuleVersion",
        "senderOrganizationId", "receiverOrganizationId", "manifestSha256", "merkleRoot",
        "senderCommitmentSha256", "senderSignatureSha256", "senderRegistryTarId",
        "senderRegistryTarVersion", "senderRegistryChecksum", "senderBlockchainChecksum",
        "capsuleRegistryTarId", "capsuleRegistryTarVersion", "capsuleRegistryChecksum",
        "capsuleBlockchainChecksum", "receiverKeyId", "outcome",
        "verificationSummarySha256", "issuedAt", "expiresAt", "nonce",
    }
    return (isinstance(payload, dict) and required.issubset(payload)
            and payload.get("schema") == "trustmesh.handover-receipt.v1"
            and payload.get("purpose") == "trustmesh:handover-receipt:v1"
            and payload.get("outcome") in {"ACCEPTED", "REJECTED"})


def _receipt_anchor_reference_check(payload: Any, readbacks: Any) -> dict:
    """Cross-bind signed receipt TAR references to the separately exported anchor claims."""
    if not isinstance(payload, dict) or not isinstance(readbacks, dict):
        return {"status": "incomplete", "anchors": {"capsule": "incomplete", "sender_commitment": "incomplete"}}
    fields = {
        "capsule": ("capsuleRegistryTarId", "capsuleRegistryTarVersion",
                    "capsuleRegistryChecksum", "capsuleBlockchainChecksum"),
        "sender_commitment": ("senderRegistryTarId", "senderRegistryTarVersion",
                              "senderRegistryChecksum", "senderBlockchainChecksum"),
    }
    results: dict[str, str] = {}
    for name, (id_field, version_field, registry_field, chain_field) in fields.items():
        anchor = readbacks.get(name)
        if not isinstance(anchor, dict) or not all(anchor.get(key) is not None for key in (
                "tar_id", "tar_version", "registry_checksum", "blockchain_checksum")):
            results[name] = "mismatch" if isinstance(anchor, dict) and anchor.get("state") == "invalid" else "incomplete"
            continue
        signed_registry = normalize_checksum(payload.get(registry_field))
        signed_chain = normalize_checksum(payload.get(chain_field))
        anchor_registry = normalize_checksum(anchor.get("registry_checksum"))
        anchor_chain = normalize_checksum(anchor.get("blockchain_checksum"))
        matches = (
            payload.get(id_field) == anchor.get("tar_id")
            and payload.get(version_field) == anchor.get("tar_version")
            and signed_registry is not None and signed_registry == anchor_registry
            and signed_chain is not None and signed_chain == anchor_chain
        )
        results[name] = ("mismatch" if not matches or anchor.get("state") == "invalid" else
                         "match" if anchor.get("state") == "verified" else "incomplete")
    status = "mismatch" if "mismatch" in results.values() else (
        "incomplete" if "incomplete" in results.values() else "match")
    return {"status": status, "anchors": results}


def _check_live_anchor(anchor: Any, client: CompellioClient) -> dict:
    if not isinstance(anchor, dict) or not anchor.get("tar_id") or not anchor.get("tar_version"):
        return {"status": "incomplete", "error": "TAR identifier/version is missing"}
    if not isinstance(anchor.get("registry_payload"), dict):
        return {"status": "incomplete", "error": "expected Registry payload is not present in the bundle"}
    try:
        remote = client.read_record(anchor["tar_id"], anchor["tar_version"])
        chain = normalize_checksum(client.read_on_chain_checksum(anchor["tar_id"], anchor["tar_version"]))
        checksum = normalize_checksum(remote.checksum)
        payload_hash = "0x" + hashlib.sha256(canonical_json(remote.data)).hexdigest()
        exact_payload = remote.id == anchor["tar_id"] and remote.version == anchor["tar_version"] \
            and remote.data == anchor.get("registry_payload")
        passed = exact_payload and checksum == payload_hash == normalize_checksum(anchor.get("registry_checksum")) \
            and chain == payload_hash and chain == normalize_checksum(anchor.get("blockchain_checksum"))
        return {"status": "match" if passed else "mismatch", "tar_id": remote.id,
                "tar_version": remote.version, "registry_checksum": checksum,
                "blockchain_checksum": chain, "payload_sha256": payload_hash,
                "payload_match": exact_payload}
    except RegistryError as exc:
        return {"status": "unavailable", "error": exc.code}
    except (TypeError, ValueError) as exc:
        return {"status": "invalid", "error": type(exc).__name__}


def verify_bundle(bundle: Any, files_dir: Optional[Path] = None,
                  live_client: Optional[CompellioClient] = None) -> dict:
    checks: dict[str, Any] = {}
    try:
        if not isinstance(bundle, dict) or bundle.get("schema") != "trustmesh.handover-verification-bundle.v1":
            raise ValueError("unsupported bundle schema")
        handover = bundle["handover"]
        capsule = bundle["capsule"]
        manifest = capsule["manifest"]
        commitment = handover["commitment"]
        signature = handover["signature"]
        items = capsule["items"]
        leaves = [entry["leaf"] for entry in manifest["items"]]
        if not leaves or len(leaves) != capsule["evidence_count"]:
            raise ValueError("manifest item count is empty or inconsistent")
        item_ids = [entry["leaf"]["evidenceVersionId"] for entry in items]
        manifest_ids = [leaf["evidenceVersionId"] for leaf in leaves]
        if len(items) != len(leaves) or len(set(item_ids)) != len(item_ids) or set(item_ids) != set(manifest_ids):
            raise ValueError("exported proof items do not cover the exact manifest file set")
        manifest_hash = hashlib.sha256(canonical_json(manifest)).hexdigest()
        tree = build_tree(leaves)
        capsule_profile_ok = (
            manifest.get("schema") == "trustmesh.evidence-capsule-manifest.v1"
            and manifest.get("capsuleId") == str(capsule["id"])
            and manifest.get("version") == capsule["version"]
            and manifest.get("merkleAlgorithm") == ALGORITHM
            and manifest.get("evidenceCount") == len(leaves)
            and all(isinstance(entry, dict) and isinstance(entry.get("leaf"), dict)
                    and entry["leaf"].get("schema") == "trustmesh.evidence-capsule-leaf.v1"
                    and entry.get("leafHash") == hash_leaf(entry["leaf"])
                    for entry in manifest["items"])
        )
        checks["capsule_profile"] = {"status": "match" if capsule_profile_ok else "mismatch"}
        checks["manifest_sha256"] = {"status": "match" if manifest_hash == capsule["manifest_sha256"]
                                     else "mismatch", "computed": manifest_hash,
                                     "recorded": capsule["manifest_sha256"]}
        checks["merkle_tree"] = {"status": "match" if tree.root == capsule["merkle_root"]
                                  and manifest.get("merkleRoot") == tree.root
                                  and capsule.get("merkle_algorithm") == ALGORITHM
                                  else "mismatch", "computed_root": tree.root,
                                  "recorded_root": capsule["merkle_root"]}
        checks["commitment_profile"] = {
            "status": "match" if _supported_commitment(commitment)
            and commitment.get("evidenceItemCount") == len(leaves) else "mismatch"
        }
        sender_signed = isinstance(signature, dict) and isinstance(signature.get("value"), str) \
            and bool(signature.get("value"))
        sender_signature_ok = _signature_check(commitment, signature, commitment.get("senderKeyId"))
        checks["sender_signature"] = {"status": "match" if sender_signature_ok else
                                      ("mismatch" if sender_signed else "missing")}
        binding = (commitment.get("handoverId") == str(handover["id"])
                   and commitment.get("capsuleId") == str(capsule["id"])
                   and commitment.get("capsuleVersion") == capsule["version"]
                   and commitment.get("manifestSha256") == capsule["manifest_sha256"]
                   and commitment.get("merkleRoot") == capsule["merkle_root"]
                   and commitment.get("senderOrganizationId") == str(handover["sender_organization_id"])
                   and commitment.get("receiverOrganizationId") == str(handover["receiver_organization_id"]))
        checks["commitment_binding"] = {"status": "match" if binding else "mismatch"}
        readbacks = bundle.get("registry_readbacks", {})
        capsule_record = readbacks.get("capsule", {})
        capsule_payload = capsule_record.get("registry_payload") if isinstance(capsule_record, dict) else None
        anchored_capsule = capsule_payload.get("capsule", {}) if isinstance(capsule_payload, dict) else {}
        anchored_merkle = anchored_capsule.get("merkle", {}) if isinstance(anchored_capsule, dict) else {}
        commitment_record = readbacks.get("sender_commitment", {})
        commitment_payload = commitment_record.get("registry_payload") if isinstance(commitment_record, dict) else None
        registered_signature = commitment_payload.get("signature", {}) if isinstance(commitment_payload, dict) else {}
        capsule_anchor_binding = (isinstance(capsule_payload, dict)
                                  and capsule_payload.get("type") == "trustmesh.evidence-capsule"
                                  and capsule_payload.get("schemaVersion") == "1.0"
                                  and capsule_payload.get("recordId") == capsule_record.get("record_id")
                                  and anchored_capsule.get("capsuleId") == str(capsule["id"])
                                  and anchored_capsule.get("version") == capsule["version"]
                                  and anchored_merkle.get("root") == capsule["merkle_root"]
                                  and anchored_capsule.get("manifestSha256") == capsule["manifest_sha256"])
        commitment_anchor_binding = (isinstance(commitment_payload, dict)
                                     and commitment_payload.get("type") == "trustmesh.handover-commitment"
                                     and commitment_payload.get("schemaVersion") == "1.0"
                                     and commitment_payload.get("commitment") == commitment
                                     and registered_signature == {
                                         "algorithm": signature.get("algorithm"),
                                         "keyId": signature.get("key_id"),
                                         "publicKey": signature.get("public_key"),
                                         "value": signature.get("value"),
                                     }
                                     and commitment_payload.get("recordId") == commitment_record.get("record_id")
                                     and commitment_payload.get("recordId") == str(handover["id"]))
        capsule_state = capsule_record.get("state") if isinstance(capsule_record, dict) else None
        commitment_state = commitment_record.get("state") if isinstance(commitment_record, dict) else None
        if capsule_state == "invalid":
            capsule_binding_status = "mismatch"
        elif capsule_payload is None:
            capsule_binding_status = "incomplete"
        elif not capsule_anchor_binding:
            capsule_binding_status = "mismatch"
        else:
            capsule_binding_status = "match" if capsule_state == "verified" else "incomplete"
        if commitment_state == "invalid":
            commitment_binding_status = "mismatch"
        elif commitment_payload is None:
            commitment_binding_status = "incomplete"
        elif not commitment_anchor_binding:
            commitment_binding_status = "mismatch"
        else:
            commitment_binding_status = "match" if commitment_state == "verified" else "incomplete"
        binding_statuses = (capsule_binding_status, commitment_binding_status)
        combined_anchor_status = ("mismatch" if "mismatch" in binding_statuses else
                                  "incomplete" if "incomplete" in binding_statuses else "match")
        checks["registry_anchor_bindings"] = {
            "status": combined_anchor_status,
            "capsule": capsule_binding_status,
            "sender_commitment": commitment_binding_status,
        }

        proof_results, file_results = [], []
        matched_files: set[Path] = set()
        for item in items:
            leaf, proof = item["leaf"], item["proof"]
            proof_ok = verify_proof(leaf, proof, capsule["merkle_root"])
            proof_results.append({"evidence_version_id": leaf["evidenceVersionId"],
                                  "status": "match" if proof_ok else "mismatch"})
            path = _file_for(files_dir, leaf["evidenceVersionId"])
            if path is None:
                file_results.append({"evidence_version_id": leaf["evidenceVersionId"], "status": "missing"})
                continue
            matched_files.add(path)
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            matches = digest == leaf["sha256"] and len(data) == leaf["sizeBytes"]
            file_results.append({"evidence_version_id": leaf["evidenceVersionId"], "file": path.name,
                                 "status": "match" if matches else "mismatch",
                                 "sha256": digest, "size_bytes": len(data)})
        checks["merkle_proofs"] = {"status": "match" if proof_results and all(
            result["status"] == "match" for result in proof_results) else "mismatch", "items": proof_results}
        unexpected_files = [path.relative_to(files_dir).as_posix()
                            for path in _inventory_files(files_dir) if path not in matched_files]
        if unexpected_files or any(result["status"] == "mismatch" for result in file_results):
            files_status = "mismatch"
        elif file_results and all(result["status"] == "match" for result in file_results):
            files_status = "match"
        else:
            files_status = "incomplete"
        checks["received_files"] = {"status": files_status, "items": file_results,
                                    "unexpected_files": unexpected_files}

        summary = handover.get("receiver_verification")
        summary_results = []
        if isinstance(summary, dict) and isinstance(summary.get("items"), list):
            summary_by_id = {row.get("evidence_version_id"): row for row in summary["items"]
                             if isinstance(row, dict) and isinstance(row.get("evidence_version_id"), str)}
            leaf_by_id = {leaf["evidenceVersionId"]: leaf for leaf in leaves}
            file_by_id = {row["evidence_version_id"]: row for row in file_results}
            if len(summary_by_id) != len(summary["items"]) or set(summary_by_id) != set(leaf_by_id):
                summary_results.append("mismatch")
            else:
                for identity, row in summary_by_id.items():
                    leaf = leaf_by_id[identity]
                    file_result = file_by_id.get(identity, {"status": "missing"})
                    consistent = (row.get("expected_sha256") == leaf["sha256"]
                                  and row.get("expected_size_bytes") == leaf["sizeBytes"]
                                  and row.get("merkle_proof") == "match")
                    error_code = row.get("error_code")
                    if error_code:
                        consistent = (consistent and summary.get("decision") == "REJECTED"
                                      and row.get("file_integrity") == "mismatch"
                                      and row.get("received_sha256") is None
                                      and row.get("received_size_bytes") is None)
                    elif file_result.get("status") == "missing":
                        summary_results.append("incomplete")
                        continue
                    else:
                        consistent = (consistent
                                      and row.get("received_sha256") == file_result.get("sha256")
                                      and row.get("received_size_bytes") == file_result.get("size_bytes"))
                        expected_match = (row.get("received_sha256") == leaf["sha256"]
                                          and row.get("received_size_bytes") == leaf["sizeBytes"])
                        consistent = consistent and row.get("file_integrity") == (
                            "match" if expected_match else "mismatch")
                    summary_results.append("match" if consistent else "mismatch")
        else:
            summary_results.append("incomplete")
        if "mismatch" in summary_results:
            summary_status = "mismatch"
        elif "incomplete" in summary_results:
            summary_status = "incomplete"
        else:
            summary_status = "match" if summary_results else "incomplete"
        checks["receiver_verification_summary"] = {"status": summary_status}

        receipt = handover.get("receiver_receipt")
        receipt_result: dict[str, Any]
        if not isinstance(receipt, dict):
            receipt_result = {"status": "missing"}
        else:
            payload, receiver_signature = receipt.get("payload"), receipt.get("signature")
            receiver_signed = isinstance(receiver_signature, dict) \
                and isinstance(receiver_signature.get("value"), str) and bool(receiver_signature.get("value"))
            if not receiver_signed:
                receipt_result = {"status": "missing", "signature": "not_signed", "bindings": "pending"}
            else:
                receipt_result = {}
            receiver_key_id = payload.get("receiverKeyId") if isinstance(payload, dict) else None
            receipt_profile_ok = _supported_receipt(payload)
            checks["receipt_profile"] = {
                "status": "match" if receipt_profile_ok else ("mismatch" if receiver_signed else "incomplete")
            }
            summary_hash = hashlib.sha256(canonical_json(summary)).hexdigest() if isinstance(summary, dict) else None
            receipt_bindings = (payload.get("handoverId") == str(handover["id"])
                                and payload.get("capsuleId") == str(capsule["id"])
                                and payload.get("capsuleVersion") == capsule["version"]
                                and payload.get("senderOrganizationId") == str(handover["sender_organization_id"])
                                and payload.get("receiverOrganizationId") == str(handover["receiver_organization_id"])
                                and payload.get("receiverKeyId") == receiver_key_id
                                and payload.get("manifestSha256") == capsule["manifest_sha256"]
                                and payload.get("merkleRoot") == capsule["merkle_root"]
                                and payload.get("senderCommitmentSha256") == hashlib.sha256(
                                    canonical_json(commitment)).hexdigest()
                                and payload.get("senderSignatureSha256") == hashlib.sha256(
                                    (signature.get("value") or "").encode("ascii")).hexdigest()
                                and payload.get("verificationSummarySha256") == summary_hash
                                and payload.get("outcome") == summary.get("decision")
                                and payload.get("outcome") in {"ACCEPTED", "REJECTED"}) if isinstance(payload, dict) and isinstance(summary, dict) and isinstance(signature, dict) else False
            signature_ok = _signature_check(payload, receiver_signature, receiver_key_id)
            outcome = payload.get("outcome") if isinstance(payload, dict) else None
            receipt_reference_check = _receipt_anchor_reference_check(payload, readbacks)
            checks["receipt_anchor_references"] = receipt_reference_check
            receipt_anchor = readbacks.get("receiver_receipt")
            anchor_ok = isinstance(receipt_anchor, dict) and receipt_anchor.get("state") == "verified"
            receipt_tar = receipt_anchor.get("registry_payload", {}) if isinstance(receipt_anchor, dict) else {}
            receipt_tar_binding = (isinstance(receipt_tar, dict)
                                  and receipt_tar.get("type") == "trustmesh.handover-receipt"
                                  and receipt_tar.get("schemaVersion") == "1.0"
                                  and receipt_tar.get("receipt") == payload
                                  and receipt_tar.get("handoverId") == str(handover["id"])
                                  and receipt_tar.get("recordId") == receipt_anchor.get("record_id")
                                  and receipt_tar.get("recordId") == payload.get("receiptId")
                                  and receipt_tar.get("signature") == {
                                      "algorithm": receiver_signature.get("algorithm"),
                                      "keyId": receiver_signature.get("key_id"),
                                      "publicKey": receiver_signature.get("public_key"),
                                      "value": receiver_signature.get("value"),
                                  })
            if receiver_signed:
                receipt_result = {"status": "match" if signature_ok and receipt_bindings and receipt_profile_ok
                                  and anchor_ok and receipt_reference_check["status"] == "match" else "incomplete",
                                  "signature": "match" if signature_ok else "mismatch",
                                  "bindings": "match" if receipt_bindings else "mismatch",
                                  "schema": "match" if receipt_profile_ok else "mismatch",
                                  "outcome": outcome,
                                  "registry_claim": "match" if anchor_ok and receipt_tar_binding else "not_verified"}
                if (not signature_ok or not receipt_bindings or not receipt_profile_ok
                        or receipt_reference_check["status"] == "mismatch" or summary_status == "mismatch"):
                    receipt_result["status"] = "mismatch"
                elif summary_status != "match" or receipt_reference_check["status"] == "incomplete":
                    receipt_result["status"] = "incomplete"
                if anchor_ok and not receipt_tar_binding:
                    receipt_result["status"] = "mismatch"
                if outcome == "ACCEPTED" and checks["received_files"]["status"] != "match":
                    receipt_result["status"] = "mismatch"
                    receipt_result["accepted_file_check"] = "mismatch"
        checks["receiver_receipt"] = receipt_result

        checks["registry_bundle_consistency"] = _bundle_anchor_consistency(readbacks)
        if live_client is not None:
            checks["live_registry_and_chain"] = {
                name: _check_live_anchor(readbacks.get(name), live_client)
                for name in ("capsule", "sender_commitment", "receiver_receipt")
                if readbacks.get(name) is not None
            }
        else:
            checks["live_registry_and_chain"] = {"status": "not_run"}
        required = ("manifest_sha256", "capsule_profile", "merkle_tree", "sender_signature",
                    "commitment_profile", "commitment_binding", "registry_anchor_bindings",
                    "merkle_proofs", "registry_bundle_consistency",
                    "receiver_verification_summary")
        if isinstance(handover.get("receiver_receipt"), dict) and isinstance(
                handover["receiver_receipt"].get("signature"), dict):
            required += ("receipt_profile", "receipt_anchor_references")
        outcome = receipt_result.get("outcome")
        file_outcome_ok = (checks["received_files"]["status"] == "match" if outcome != "REJECTED"
                           else checks["receiver_verification_summary"]["status"] == "match")
        base_ok = all(checks[name]["status"] == "match" for name in required)
        base_ok = base_ok and file_outcome_ok
        live = checks["live_registry_and_chain"]
        live_results = list(live.values()) if isinstance(live, dict) and "status" not in live else []
        live_receipt = live.get("receiver_receipt") if isinstance(live, dict) else None
        if live_client is not None and isinstance(live_receipt, dict) and live_receipt.get("status") == "match" \
                and receipt_result.get("signature") == "match" and receipt_result.get("bindings") == "match":
            receipt_result["status"] = "match"
            receipt_result["registry_claim"] = "match"
        receipt_ok = receipt_result.get("status") == "match"
        live_mismatch = any(result.get("status") in {"mismatch", "invalid"} for result in live_results)
        live_unavailable = any(result.get("status") == "unavailable" for result in live_results)
        live_complete = bool(live_results) and all(result.get("status") == "match" for result in live_results)
        has_receipt = receipt_result.get("status") != "missing"
        hard_failure = any(checks[name].get("status") == "mismatch" for name in required) \
            or (outcome != "REJECTED" and checks["received_files"].get("status") == "mismatch") \
            or bool(checks["received_files"].get("unexpected_files")) \
            or checks["receiver_receipt"].get("signature") == "mismatch"
        readback_unavailable = any(isinstance(readbacks.get(name), dict)
                                   and readbacks[name].get("state") == "unavailable"
                                   for name in ("capsule", "sender_commitment", "receiver_receipt"))
        if hard_failure or live_mismatch:
            status = "FAILED"
        elif live_unavailable or (live_client is None and readback_unavailable):
            status = "UNAVAILABLE"
        elif handover.get("status") in {
            "draft", "pending_registry", "pending_acknowledgment", "receipt_pending_registry"
        }:
            status = "PENDING"
        elif not has_receipt:
            status = "INCOMPLETE"
        elif base_ok and receipt_ok and live.get("status") == "not_run":
            status = "OFFLINE_PROOF_VALID"
        elif base_ok and receipt_ok and live_complete:
            status = "REJECTED" if outcome == "REJECTED" else "VERIFIED"
        else:
            status = "INCOMPLETE"
        return {"status": status, "handover_id": handover.get("id"), "checks": checks,
                "live_registry_note": "VERIFIED requires --live and a successful read of each included TAR and chain checksum."}
    except (AttributeError, KeyError, TypeError, ValueError, OSError) as exc:
        return {"status": "INVALID_BUNDLE", "error": str(exc), "checks": checks}


def _bundle_anchor_consistency(readbacks: Any) -> dict:
    if not isinstance(readbacks, dict):
        return {"status": "invalid"}
    results = {}
    for name in ("capsule", "sender_commitment", "receiver_receipt"):
        anchor = readbacks.get(name)
        if anchor is None:
            if name == "receiver_receipt":
                continue
            results[name] = "incomplete"
            continue
        if not isinstance(anchor, dict):
            results[name] = "incomplete"
            continue
        if anchor.get("state") == "invalid":
            results[name] = "mismatch"
            continue
        payload = anchor.get("registry_payload")
        if not isinstance(payload, dict):
            results[name] = "incomplete"
            continue
        checksum = "0x" + hashlib.sha256(canonical_json(payload)).hexdigest()
        consistent = (checksum == normalize_checksum(anchor.get("registry_checksum"))
                      and checksum == normalize_checksum(anchor.get("blockchain_checksum"))
                      and anchor.get("payload_check") == "match"
                      and anchor.get("blockchain_check") == "match")
        results[name] = ("mismatch" if not consistent else
                         "match" if anchor.get("state") == "verified" else "incomplete")
    status = "match" if results and all(value == "match" for value in results.values()) else "incomplete"
    if any(value == "mismatch" for value in results.values()):
        status = "mismatch"
    return {"status": status, "anchors": results, "note": "Offline values are claims in the export; --live independently re-reads them."}


def _live_client() -> CompellioClient:
    from app.core.config import Settings
    config = Settings(_env_file=ROOT / ".env").compellio_config()
    if config is None:
        raise ValueError("Compellio is not configured; provide Registry and chain settings in .env.")
    return CompellioClient(config)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="exported handover verification bundle JSON")
    parser.add_argument("--files-dir", type=Path, help="directory holding downloaded evidence named <evidenceVersionId>--<filename>")
    parser.add_argument("--live", action="store_true", help="re-read the actual Compellio TARs and on-chain checksums using .env")
    args = parser.parse_args()
    try:
        bundle = _read_json(args.bundle)
        client = _live_client() if args.live else None
        result = verify_bundle(bundle, args.files_dir, client)
    except (OSError, ValueError, RegistryError) as exc:
        print(json.dumps({"status": "BLOCKED", "error": str(exc)}, indent=2))
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["status"] in {"VERIFIED", "REJECTED"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
