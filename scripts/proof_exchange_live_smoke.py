"""Run a real two-organization Proof of Exchange against local Compose.

Creates uniquely named synthetic organizations and a non-empty PDF, generates
Ed25519 keys in memory, submits only public keys/signatures, and uses the
configured Compellio Registry and chain. Created test records are retained.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.core.canonical import canonical_json  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.modules.handovers.signatures import encode_bytes, key_id  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402


class SmokeFailure(Exception):
    def __init__(self, stage: str, code: str):
        super().__init__(f"{stage}:{code}")
        self.stage, self.code = stage, code


class Api:
    def __init__(self, base_url: str):
        parsed = urlsplit(base_url)
        if (parsed.scheme != "http" or parsed.hostname not in {
                "frontend", "localhost", "127.0.0.1", "trustmesh-frontend-1"}
                or parsed.username or parsed.password or parsed.path not in ("", "/")
                or parsed.query or parsed.fragment):
            raise SmokeFailure("preflight", "base_url_must_be_local_http")
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({"Accept": "application/json", "User-Agent": "TrustMesh-Local-E2E/1.0"})
        self.csrf_token: str | None = None

    def call(self, method: str, path: str, *, expected: tuple[int, ...] = (200,),
             json_body: dict | None = None, data: dict | None = None,
             files: dict | None = None, params: dict | None = None) -> Any:
        headers = {"X-CSRF-Token": self.csrf_token} if method.upper() in {
            "POST", "PATCH", "PUT", "DELETE"
        } and self.csrf_token else {}
        try:
            response = self.session.request(method, self.base_url + path, headers=headers,
                                            json=json_body, data=data, files=files, params=params,
                                            timeout=(5, 45))
        except requests.RequestException as exc:
            raise SmokeFailure("transport", type(exc).__name__) from None
        if response.status_code not in expected:
            code = "unexpected_response"
            try:
                error = response.json().get("error")
                if isinstance(error, dict) and isinstance(error.get("code"), str):
                    code = error["code"]
            except (ValueError, AttributeError):
                pass
            raise SmokeFailure(f"{method.upper()} {path} {response.status_code}", code)
        if response.status_code == 204:
            return None
        try:
            return response.json()
        except ValueError:
            raise SmokeFailure(f"{method.upper()} {path}", "invalid_json_response") from None

    def get(self, path: str, *, params: dict | None = None) -> Any:
        return self.call("GET", path, params=params)

    def post(self, path: str, body: dict, *, expected: tuple[int, ...] = (200,)) -> Any:
        return self.call("POST", path, expected=expected, json_body=body)

    def login(self, email: str, password: str) -> dict:
        result = self.post("/api/auth/login", {"email": email, "password": password})
        self.csrf_token = result.get("csrf_token")
        if not isinstance(self.csrf_token, str) or not self.csrf_token:
            raise SmokeFailure("login", "csrf_token_missing")
        return result


def new_account(api: Api, *, run_id: str, label: str, slug: str) -> dict:
    email, password = f"trustmesh-live-{run_id}-{label.lower()}@example.invalid", secrets.token_urlsafe(36)
    api.post("/api/auth/register", {
        "email": email, "full_name": f"TrustMesh Local Test {label}", "password": password,
    }, expected=(201,))
    api.login(email, password)
    organization = api.post("/api/organizations", {
        "name": f"TRUSTMESH TEST {run_id} {label}", "slug": slug,
    }, expected=(201,))
    session = api.login(email, password)
    if (not isinstance(session.get("active_organization"), dict)
            or session["active_organization"].get("id") != organization.get("id")):
        raise SmokeFailure("organization", "active_organization_mismatch")
    return {"api": api, "organization_id": str(organization["id"]), "slug": slug}


def register_key(api: Api, label: str) -> tuple[Ed25519PrivateKey, dict]:
    private = Ed25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    public_encoded, stable_id = encode_bytes(public_raw), key_id(public_raw)
    challenge = api.post("/api/organizations/current/signing-keys/challenges", {
        "public_key": public_encoded, "display_name": f"Local synthetic test key {label}",
    }, expected=(201,))
    signature = encode_bytes(private.sign(canonical_json(challenge["challenge"])))
    registered = api.post(
        f"/api/organizations/current/signing-keys/challenges/{challenge['challenge_id']}/verify",
        {"signature": signature}, expected=(201,))
    if (registered.get("key_id") != stable_id or registered.get("status") != "active"
            or not registered.get("proof_of_possession_verified_at")):
        raise SmokeFailure("key_registration", "proof_of_possession_not_confirmed")
    return private, registered


def wait_capsule_readback(api: Api, incident_id: str, capsule_id: str, version: int,
                          timeout: int) -> tuple[dict, dict]:
    timeline = api.get(f"/api/incidents/{incident_id}/timeline")
    seal_events = [event for event in timeline.get("events", [])
                   if event.get("event_type") == "capsule.sealed"
                   and str((event.get("payload") or {}).get("capsule_id")) == capsule_id]
    if len(seal_events) != 1:
        raise SmokeFailure("capsule_history", "unique_seal_event_not_found")
    seal_seq = int(seal_events[0]["seq"])
    event_sequences = {str(event["id"]): int(event["seq"]) for event in timeline.get("events", [])}
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = api.get(f"/api/capsules/{capsule_id}/versions/{version}")
        registry = current.get("registry") or {}
        if registry.get("status") == "registered":
            registered_records = api.get("/api/registry/records", params={"status": "registered", "page_size": 100})
            checkpoint_covers_seal = any(
                item.get("subject_type") == "chain_checkpoint"
                and event_sequences.get(str(item.get("subject_id")), 0) >= seal_seq
                for item in registered_records.get("items", [])
            )
            if not checkpoint_covers_seal:
                time.sleep(4)
                continue
            verification = api.post(f"/api/capsules/{capsule_id}/versions/{version}/verify", {})
            if verification.get("outcome") != "VERIFIED":
                details = {key: verification.get(key) for key in (
                    "registry_state", "registry_status", "registry_payload_check", "blockchain_check",
                    "history_anchor_status", "history_anchor_covers_seal", "findings",
                )}
                code = json.dumps({"outcome": verification.get("outcome"), **details}, sort_keys=True)
                raise SmokeFailure("capsule_live_verification", code[:700])
            if (verification.get("registry_payload_check") != "match"
                    or verification.get("blockchain_check") != "match"
                    or verification.get("tar_id") != registry.get("tar_id")
                    or verification.get("tar_version") != registry.get("tar_version")
                    or verification.get("history_anchor_status") != "registry"
                    or verification.get("history_anchor_covers_seal") is not True):
                raise SmokeFailure("capsule_live_verification", "exact_registry_chain_or_history_check_missing")
            current = api.get(f"/api/capsules/{capsule_id}/versions/{version}")
            verified_registry = current.get("registry") or {}
            if not verified_registry.get("readback_verified_at"):
                raise SmokeFailure("capsule_live_verification", "readback_timestamp_not_persisted")
            return current, verification
        if registry.get("status") == "failed":
            raise SmokeFailure("capsule_registry", str(registry.get("last_error_code") or "registry_write_failed"))
        time.sleep(4)
    raise SmokeFailure("capsule_registry", "exact_version_readback_timeout")


def wait_handover(api: Api, handover_id: str, wanted: set[str], timeout: int) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = api.get(f"/api/handovers/{handover_id}")
        state = current.get("status")
        if state in wanted:
            return current
        if state in {"verification_incomplete", "revoked"}:
            raise SmokeFailure("handover_state", str(state))
        time.sleep(4)
    raise SmokeFailure("handover_state", "state_timeout")


def safe_filename(value: Any) -> str:
    name = Path(str(value)).name
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip("._")
    return (name or "synthetic-evidence.bin")[:120]


def run(args: argparse.Namespace) -> dict:
    settings = get_settings()
    config = settings.compellio_config()
    if settings.environment == "production":
        raise SmokeFailure("preflight", "refusing_production_environment")
    if not settings.registration_open:
        raise SmokeFailure("preflight", "registration_closed")
    if config is None or config.problems() or config.blockchain_problems():
        raise SmokeFailure("preflight", "compellio_or_chain_not_configured")

    api_a, api_b = Api(args.base_url), Api(args.base_url)
    run_id = uuid.uuid4().hex[:10]
    slug_a, slug_b = f"tm-live-{run_id}-a", f"tm-live-{run_id}-b"
    org_a = new_account(api_a, run_id=run_id, label="A", slug=slug_a)
    org_b = new_account(api_b, run_id=run_id, label="B", slug=slug_b)
    status = api_a.get("/api/integration/status")
    if status.get("mode") != "configured" or status.get("blockchain_configured") is not True:
        raise SmokeFailure("preflight", "organization_registry_status_not_configured")

    sender_private, sender_key = register_key(api_a, "sender")
    receiver_private, receiver_key = register_key(api_b, "receiver")
    receiver_lookup = api_a.get("/api/organizations/lookup", params={"slug": slug_b})
    if str(receiver_lookup.get("id")) != org_b["organization_id"]:
        raise SmokeFailure("organization_lookup", "receiver_id_mismatch")

    incident = api_a.post("/api/incidents", {
        "title": f"Local synthetic exchange {run_id}",
        "description": "Synthetic bytes for a local Proof of Exchange integration check.",
        "severity": "low", "notified_organization_id": org_b["organization_id"],
    }, expected=(201,))
    incident_id = str(incident["id"])
    evidence_bytes = (
        b"%PDF-1.7\n% Synthetic TrustMesh live Proof of Exchange test artifact.\n"
        + f"Run: {run_id}\n".encode("ascii")
        + b"Purpose: validate original bytes, signed exchange and exact local Registry anchors.\n%%EOF\n"
    )
    uploaded = api_a.call(
        "POST", f"/api/incidents/{incident_id}/evidence", expected=(201,),
        data={"title": f"Synthetic evidence {run_id}", "description": "Non-sensitive local test bytes."},
        files={"file": ("synthetic-evidence.pdf", evidence_bytes, "application/pdf")},
    )
    evidence_id = str(uploaded["id"])
    latest = uploaded.get("latest_version")
    if not isinstance(latest, dict) or not latest.get("id") or int(latest.get("size_bytes", 0)) <= 0:
        raise SmokeFailure("evidence_upload", "nonempty_version_missing")
    evidence_version_id = str(latest["id"])
    file_hash = hashlib.sha256(evidence_bytes).hexdigest()
    if latest.get("sha256") != file_hash or int(latest.get("size_bytes")) != len(evidence_bytes):
        raise SmokeFailure("evidence_upload", "stored_original_bytes_mismatch")
    api_a.post(f"/api/evidence/{evidence_id}/share", {})
    api_a.post(f"/api/incidents/{incident_id}/report", {})

    capsule = api_a.post(f"/api/incidents/{incident_id}/capsules", {
        "title": f"Synthetic evidence package {run_id}",
        "description": "Non-sensitive local Proof of Exchange test capsule.",
    }, expected=(201,))
    capsule_id = str(capsule["id"])
    api_a.post(f"/api/capsules/{capsule_id}/items", {"evidence_version_id": evidence_version_id})
    sealed = api_a.post(f"/api/capsules/{capsule_id}/seal", {})
    version_number = int(sealed["version_number"])
    capsule_version, capsule_verification = wait_capsule_readback(
        api_a, incident_id, capsule_id, version_number, args.timeout,
    )

    handover = api_a.post(
        f"/api/capsules/{capsule_id}/versions/{version_number}/handovers",
        {"receiver_organization_id": org_b["organization_id"],
         "sender_key_id": sender_key["key_id"], "idempotency_key": str(uuid.uuid4())},
        expected=(201,))
    handover_id = str(handover["id"])
    sender_signature = encode_bytes(sender_private.sign(canonical_json(handover["commitment"])))
    api_a.post(f"/api/handovers/{handover_id}/commitment-signature", {"signature": sender_signature})
    final_sender_stage = wait_handover(api_b, handover_id, {"pending_acknowledgment"}, args.timeout)

    package = api_b.get(f"/api/handovers/{handover_id}/package")
    if (str(package.get("capsule_id")) != capsule_id
            or int(package.get("capsule_version", 0)) != version_number
            or package.get("manifest_sha256") != handover["commitment"].get("manifestSha256")
            or len(package.get("items") or []) != 1):
        raise SmokeFailure("receiver_package", "capsule_binding_mismatch")
    received_files, local_files = [], []
    for item in package["items"]:
        leaf = item.get("leaf") or {}
        download_url = urljoin(args.base_url.rstrip("/") + "/", str(item.get("download_url", "")))
        if urlsplit(download_url).netloc != urlsplit(args.base_url).netloc:
            raise SmokeFailure("receiver_download", "cross_origin_url_refused")
        try:
            response = api_b.session.get(download_url, timeout=(5, 45))
        except requests.RequestException as exc:
            raise SmokeFailure("receiver_download", type(exc).__name__) from None
        if response.status_code != 200:
            raise SmokeFailure("receiver_download", f"http_{response.status_code}")
        received = response.content
        received_hash = hashlib.sha256(received).hexdigest()
        if received_hash != leaf.get("sha256") or len(received) != int(leaf.get("sizeBytes", -1)):
            raise SmokeFailure("receiver_download", "original_file_hash_or_size_mismatch")
        version_id = str(leaf.get("evidenceVersionId", ""))
        if version_id != evidence_version_id:
            raise SmokeFailure("receiver_download", "unexpected_evidence_version_id")
        received_files.append({
            "evidence_version_id": version_id, "sha256": received_hash, "size_bytes": len(received),
        })
        local_files.append((f"{version_id}--{safe_filename(item.get('filename'))}", received))

    verification = api_b.post(f"/api/handovers/{handover_id}/verification", {
        "receiver_key_id": receiver_key["key_id"], "decision": "accepted",
        "rejection_reason": "", "files": received_files,
    })
    receipt_payload = verification["receipt_payload"]
    if receipt_payload.get("outcome") != "ACCEPTED":
        raise SmokeFailure("receiver_verification", "acceptance_payload_not_returned")
    receiver_signature = encode_bytes(receiver_private.sign(canonical_json(receipt_payload)))
    signed_receipt = api_b.post(
        f"/api/handovers/{handover_id}/receipt-signature", {"signature": receiver_signature})
    if signed_receipt.get("status") != "receipt_pending_registry":
        raise SmokeFailure("receiver_receipt", "receipt_tar_not_queued")
    final = wait_handover(api_b, handover_id, {"accepted"}, args.timeout)
    bundle = api_b.get(f"/api/handovers/{handover_id}/bundle")
    if bundle.get("schema") != "trustmesh.handover-verification-bundle.v1":
        raise SmokeFailure("auditor_bundle", "unsupported_bundle_schema")

    with tempfile.TemporaryDirectory(prefix="trustmesh-live-poe-") as temporary:
        temp_root, files_dir = Path(temporary), Path(temporary) / "evidence"
        files_dir.mkdir()
        bundle_path = temp_root / "handover-bundle.json"
        bundle_path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        for filename, content in local_files:
            (files_dir / filename).write_bytes(content)
        auditor = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "verify_handover_bundle.py"),
             str(bundle_path), "--files-dir", str(files_dir), "--live"],
            cwd=ROOT, env=os.environ.copy(), capture_output=True, text=True, timeout=180, check=False)
        try:
            audit_result = json.loads(auditor.stdout)
        except (ValueError, TypeError):
            audit_result = {}
        if auditor.returncode != 0 or audit_result.get("status") != "VERIFIED":
            raise SmokeFailure("independent_live_audit", str(audit_result.get("status") or "auditor_failed"))
        checks = audit_result.get("checks") or {}
        anchors = checks.get("live_registry_and_chain") or {}
        if set(anchors) != {"capsule", "sender_commitment", "receiver_receipt"} or any(
                not isinstance(anchor, dict) or anchor.get("status") != "match"
                for anchor in anchors.values()):
            raise SmokeFailure("independent_live_audit", "not_all_exact_tar_and_chain_checks_matched")
        summary = {
            "result": "PASS",
            "scope": "local Compose PostgreSQL + real Compellio Registry + local Anvil",
            "created_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "organizations": {"sender_id": org_a["organization_id"], "receiver_id": org_b["organization_id"]},
            "incident_id": incident_id, "capsule_id": capsule_id, "capsule_version": version_number,
            "capsule_manifest_sha256": capsule_version.get("manifest_sha256"),
            "capsule_merkle_root": capsule_version.get("merkle_root"), "handover_id": handover_id,
            "capsule_verification": capsule_verification.get("outcome"),
            "final_handover_status": final.get("status"),
            "receiver_outcome": (final.get("receiver_receipt") or {}).get("payload", {}).get("outcome"),
            "evidence": {"bytes": len(evidence_bytes), "sha256": file_hash},
            "anchors": {name: {
                "tar_id": anchor.get("tar_id"), "tar_version": anchor.get("tar_version"),
                "registry_checksum": anchor.get("registry_checksum"),
                "blockchain_checksum": anchor.get("blockchain_checksum"), "live_audit": anchor.get("status"),
            } for name, anchor in sorted(anchors.items())},
            "independent_live_auditor": audit_result.get("status"),
            "sender_stage": final_sender_stage.get("status"),
        }
        if args.artifact_dir:
            output = Path(args.artifact_dir).resolve()
            output.mkdir(parents=True, exist_ok=True)
            evidence_dir = output / "evidence"
            evidence_dir.mkdir(exist_ok=True)
            (output / "handover-bundle.json").write_text(
                json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            for filename, content in local_files:
                (evidence_dir / filename).write_bytes(content)
            (output / "auditor-live-result.json").write_text(
                json.dumps(audit_result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            (output / "run-summary.json").write_text(
                json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://frontend:8080",
                        help="local Docker Compose frontend URL (default: http://frontend:8080)")
    parser.add_argument("--timeout", type=int, default=240, help="exact Registry read-back timeout in seconds")
    parser.add_argument("--artifact-dir", help="optional directory for synthetic proof artifacts")
    args = parser.parse_args()
    if args.timeout < 15 or args.timeout > 900:
        parser.error("--timeout must be between 15 and 900 seconds")
    try:
        result = run(args)
    except SmokeFailure as exc:
        print(json.dumps({"result": "BLOCKED", "stage": exc.stage, "code": exc.code}, sort_keys=True))
        return 2
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"result": "FAIL", "stage": "runner", "code": type(exc).__name__}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
