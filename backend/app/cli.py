"""Operator CLI.  Usage: python -m app.cli <command> [options]

  create-organization   bootstrap an organization and its first owner (use when public registration is closed)
  verify-chains         recompute every hash chain in the database; exit code 1 if any is broken
  registry-smoke-test   REAL create + read-back against the configured registry (may consume credits)
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import secrets
import sys
import uuid
from urllib.parse import urlsplit

from pydantic import ValidationError
from sqlalchemy import select

from app.core.chain import format_timestamp
from app.core.canonical import canonical_json
from app.core.clock import utcnow
from app.core.config import get_settings
from app.core.db import get_session_factory
from app.core.passwords import hash_password
from app.core.tokens import password_problems
from app.integrations.compellio import CompellioClient, RegistryError, payloads
from app.integrations.compellio.client import normalize_checksum
from app.models import Incident, Membership, Organization, User
from app.modules.audit.service import record_audit, verify_audit_chain, verify_incident_chain
from app.schemas import OrgCreateIn


def cmd_create_organization(args: argparse.Namespace) -> int:
    try:
        spec = OrgCreateIn(name=args.name, slug=args.slug)
    except ValidationError as exc:
        print("Invalid organization:", "; ".join(f"{e['loc'][-1]}: {e['msg']}" for e in exc.errors()))
        return 2
    email = args.owner_email.strip().lower()
    password = os.environ.get("TRUSTMESH_OWNER_PASSWORD") or getpass.getpass("Owner password (not echoed): ")
    problems = password_problems(password, email=email, full_name=args.owner_name)
    if problems:
        print("Password rejected:", ", ".join(problems))
        return 2
    with get_session_factory()() as db:
        if db.scalar(select(Organization.id).where(Organization.slug == spec.slug)):
            print("An organization with this slug already exists.")
            return 1
        user = db.scalar(select(User).where(User.email == email))
        if user is None:
            user = User(email=email, full_name=args.owner_name, password_hash=hash_password(password),
                        email_verified_at=utcnow())
            db.add(user)
            db.flush()
        org = Organization(name=spec.name, slug=spec.slug, created_by_user_id=user.id)
        db.add(org)
        db.flush()
        db.add(Membership(organization_id=org.id, user_id=user.id, role="owner"))
        record_audit(db, org_id=org.id, actor_user_id=None, event_type="organization.created_by_operator",
                     object_type="organization", object_id=org.id, payload={"slug": spec.slug})
        db.commit()
        print(f"Created organization {org.id} ({spec.slug}) with owner {email}")
    return 0


def cmd_verify_chains(_args: argparse.Namespace) -> int:
    broken = checked = 0
    with get_session_factory()() as db:
        for (incident_id,) in db.execute(select(Incident.id)).all():
            result = verify_incident_chain(db, incident_id)
            checked += 1
            if not result.ok:
                broken += 1
                print(f"BROKEN incident chain {incident_id}: {result.error_code} at seq {result.error_seq}")
        org_ids = [o for (o,) in db.execute(select(Organization.id)).all()] + [None]
        for org_id in org_ids:
            result = verify_audit_chain(db, org_id)
            checked += 1
            if not result.ok:
                broken += 1
                print(f"BROKEN audit chain {org_id or 'system'}: {result.error_code} at seq {result.error_seq}")
    print(f"{checked} chains checked, {broken} broken. (Tail truncation is only detectable via registry anchors: "
          "use GET /api/incidents/<id>/verify-chain?deep=true)")
    return 1 if broken else 0


def cmd_registry_smoke_test(args: argparse.Namespace) -> int:
    settings = get_settings()
    cfg = settings.compellio_config()
    if cfg is None or cfg.problems():
        print("Registry integration is not usable:", "not_configured" if cfg is None else ", ".join(cfg.problems()))
        return 2
    print(f"Target: {cfg.host_label}  create={cfg.create_path}  read={cfg.read_path_template}")
    if not args.confirm:
        print("Dry run. Re-run with --confirm to create ONE test record (this may consume registry credits).")
        return 0
    random_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    payload = payloads.evidence_payload(
        record_id=str(uuid.uuid4()), incident_id="smoke-test", evidence_id="smoke-test", organization_id="smoke-test",
        version_number=1, sha256=random_hash, size_bytes=0, event_seq=1, event_hash=random_hash,
        recorded_at=format_timestamp(utcnow()))
    client = CompellioClient(cfg)
    try:
        created = client.create_record(payload)
        print(f"CREATE ok: http={created.http_status} id={created.id} receipt={created.receipt} ({created.duration_ms} ms)")
        if not created.id:
            print("The registry returned only a receipt (no permanent id). Read-back cannot be tested yet.")
            return 3
        if created.version is None or created.checksum is None:
            print("CREATE returned a TAR without its required version or checksum.")
            return 3
        remote = client.read_record(created.id, created.version)
        blockchain_checksum = client.read_on_chain_checksum(created.id, created.version)
    except RegistryError as err:
        print(f"FAILED: code={err.code} http={err.status} delivery={err.delivery}\n  {err.message}")
        print("  Compare cfg with the Compellio Getting Started guide (auth header, paths).")
        return 1
    sha, rid = payloads.evidence_claims(remote.data)
    payload_checksum = "0x" + hashlib.sha256(canonical_json(remote.data or {})).hexdigest()
    ok = (sha == random_hash and rid == payload["recordId"] and remote.id == created.id
          and remote.version == created.version and normalize_checksum(created.checksum) == payload_checksum
          and normalize_checksum(remote.checksum) == payload_checksum
          and normalize_checksum(blockchain_checksum) == payload_checksum)
    print("READ + chain checksum:", "MATCH" if ok else "MISMATCH")
    print(json.dumps({"round_trip_verified": ok, "tar_id": created.id, "tar_version": created.version,
                      "payload_sha256_jcs": payload_checksum, "registry_checksum": created.checksum,
                      "blockchain_checksum": blockchain_checksum}, indent=2))
    return 0 if ok else 1


def cmd_registry_update_smoke_test(args: argparse.Namespace) -> int:
    """Create or safely resume a local synthetic TAR update, then verify versions and chain."""
    settings = get_settings()
    cfg = settings.compellio_config()
    if cfg is None or cfg.problems() or cfg.blockchain_problems():
        problems = ["not_configured"] if cfg is None else cfg.problems() + cfg.blockchain_problems()
        print("Registry update integration is not usable:", ", ".join(problems))
        return 2

    registry_host = (urlsplit(cfg.base_url).hostname or "").lower()
    rpc_host = (urlsplit(cfg.blockchain_rpc_url or "").hostname or "").lower()
    registry_local = registry_host in {"localhost", "127.0.0.1", "::1", "registry-api"}
    rpc_local = rpc_host in {"localhost", "127.0.0.1", "::1", "ethereum"}
    print(f"Target: Registry={cfg.host_label}  RPC={cfg.blockchain_host_label}")
    resume_tar_id = getattr(args, "tar_id", None)
    if not args.confirm:
        if resume_tar_id:
            print("Dry run. With --confirm, verify this local synthetic TAR is still at v1, then append v2 (one write).")
        else:
            print("Dry run. Re-run with --confirm to create one TAR and append a second version (two writes).")
        return 0
    if not (registry_local and rpc_local) or cfg.proxy_url:
        print("Refusing writes: this smoke command is restricted to the local Registry/Anvil targets.")
        return 2

    base_payload = None
    if not resume_tar_id:
        random_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        base_payload = payloads.evidence_payload(
            record_id=str(uuid.uuid4()), incident_id="smoke-test", evidence_id="smoke-test",
            organization_id="smoke-test", version_number=1, sha256=random_hash, size_bytes=0,
            event_seq=1, event_hash=random_hash, recorded_at=format_timestamp(utcnow()))
    client = CompellioClient(cfg)
    tar_id = resume_tar_id
    stage = "POST v1"
    try:
        if resume_tar_id:
            stage = "preflight latest version"
            latest_before = client.read_latest_record(tar_id)
            if latest_before.version != 1:
                print(f"Refusing resume: latest TAR version is {latest_before.version}, expected 1; no write made. tar_id={tar_id}")
                return 2
            stage = "read exact v1 and verify its chain checksum"
            v1_before = client.read_record(tar_id, 1)
            chain_v1_before = client.read_on_chain_checksum(tar_id, 1)
            sha_v1 = "0x" + hashlib.sha256(canonical_json(v1_before.data or {})).hexdigest()
            if (latest_before.data != v1_before.data
                    or normalize_checksum(latest_before.checksum) != sha_v1
                    or normalize_checksum(v1_before.checksum) != sha_v1
                    or normalize_checksum(chain_v1_before) != sha_v1):
                print(f"Refusing resume: v1 Registry/history/chain checks do not agree; no write made. tar_id={tar_id}")
                return 1
            reference = v1_before.data.get("reference") if isinstance(v1_before.data, dict) else None
            evidence = v1_before.data.get("evidence") if isinstance(v1_before.data, dict) else None
            local_chain = v1_before.data.get("localChain") if isinstance(v1_before.data, dict) else None
            digest = evidence.get("sha256") if isinstance(evidence, dict) else None
            if not (
                isinstance(digest, str) and len(digest) == 64
                and all(ch in "0123456789abcdef" for ch in digest)
                and v1_before.data.get("type") == "trustmesh.evidence-record"
                and reference == {"evidenceId": "smoke-test", "incidentId": "smoke-test",
                                 "organizationId": "smoke-test"}
                and evidence.get("hashAlgorithm") == "SHA-256"
                and evidence.get("version") == 1 and evidence.get("sizeBytes") == 0
                and local_chain == {"eventHash": digest, "eventSeq": 1}
                and "smokeTest" not in v1_before.data
            ):
                print(f"Refusing resume: TAR v1 is not an unmodified synthetic smoke record; no write made. tar_id={tar_id}")
                return 2
            base_payload = v1_before.data
            print(f"RESUME v1 verified: id={tar_id} version=1 registry+chain checksum MATCH", flush=True)
        else:
            stage = "POST v1"
            created = client.create_record(base_payload)
            tar_id = created.id
            print(f"POST v1: http={created.http_status} id={tar_id} version={created.version}", flush=True)
            if created.http_status != 201 or not tar_id or created.version != 1 or not created.checksum:
                print("CREATE did not return the expected permanent version-1 TAR.")
                return 3

            stage = "read exact v1 and verify its chain checksum"
            v1_before = client.read_record(tar_id, 1)
            chain_v1_before = client.read_on_chain_checksum(tar_id, 1)
            sha_v1 = "0x" + hashlib.sha256(canonical_json(v1_before.data or {})).hexdigest()
            if (v1_before.data != base_payload or normalize_checksum(v1_before.checksum) != sha_v1
                    or normalize_checksum(created.checksum) != sha_v1
                    or normalize_checksum(chain_v1_before) != sha_v1):
                print(f"Version 1 did not match its JCS/Registry/chain checksum. tar_id={tar_id}")
                return 1

        payload_v2 = {**base_payload, "smokeTest": {"runId": str(uuid.uuid4()), "revision": 2}}
        stage = "PUT v2"
        print(f"PUT v2: appending version 2 to {tar_id}", flush=True)
        updated = client.update_record(tar_id, payload_v2)
        print(f"PUT v2: http={updated.http_status} id={updated.id} version={updated.version}", flush=True)
        if updated.id != tar_id or updated.version != 2:
            print(f"UPDATE did not append version 2 to the same TAR. tar_id={tar_id}")
            return 1

        stage = "read both versions and verify chain checksums"
        print(f"VERIFY v1/v2: Registry history and on-chain checksums for {tar_id}", flush=True)
        latest = client.read_latest_record(tar_id)
        v1_after = client.read_record(tar_id, 1)
        v2 = client.read_record(tar_id, 2)
        chain_v1_after = client.read_on_chain_checksum(tar_id, 1)
        chain_v2 = client.read_on_chain_checksum(tar_id, 2)
        sha_v1_after = "0x" + hashlib.sha256(canonical_json(v1_after.data or {})).hexdigest()
        sha_v2 = "0x" + hashlib.sha256(canonical_json(v2.data or {})).hexdigest()
        ok = (
            latest.id == tar_id and latest.version == 2 and latest.data == payload_v2
            and normalize_checksum(latest.checksum) == sha_v2
            and v1_after.version == 1 and v1_after.data == base_payload
            and v2.version == 2 and v2.data == payload_v2
            and sha_v1_after == sha_v1
            and normalize_checksum(v1_after.checksum) == sha_v1
            and normalize_checksum(chain_v1_before) == normalize_checksum(chain_v1_after) == sha_v1
            and normalize_checksum(v2.checksum) == normalize_checksum(updated.checksum) == sha_v2
            and normalize_checksum(chain_v2) == sha_v2
        )
        print("Version history + JCS + Registry + chain:", "MATCH" if ok else "MISMATCH")
        print(json.dumps({
            "verified": ok,
            "tar_id": tar_id,
            "versions": [1, 2],
            "version_1_jcs_sha256": sha_v1_after,
            "version_1_registry_checksum": v1_after.checksum,
            "version_1_chain_checksum": chain_v1_after,
            "version_2_jcs_sha256": sha_v2,
            "version_2_registry_checksum": v2.checksum,
            "version_2_chain_checksum": chain_v2,
        }, indent=2))
        return 0 if ok else 1
    except RegistryError as err:
        print(f"FAILED during {stage}: code={err.code} http={err.status} delivery={err.delivery} tar_id={tar_id or 'not-created'}\n  {err.message}")
        return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    org = sub.add_parser("create-organization")
    org.add_argument("--name", required=True)
    org.add_argument("--slug", required=True)
    org.add_argument("--owner-email", required=True)
    org.add_argument("--owner-name", required=True)
    org.set_defaults(func=cmd_create_organization)
    sub.add_parser("verify-chains").set_defaults(func=cmd_verify_chains)
    smoke = sub.add_parser("registry-smoke-test")
    smoke.add_argument("--confirm", action="store_true", help="actually create a test record")
    smoke.set_defaults(func=cmd_registry_smoke_test)
    update_smoke = sub.add_parser("registry-update-smoke-test")
    update_smoke.add_argument("--confirm", action="store_true", help="perform the local Registry update test")
    update_smoke.add_argument("--tar-id", help="resume a local synthetic TAR at v1 without creating a duplicate TAR")
    update_smoke.set_defaults(func=cmd_registry_update_smoke_test)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
