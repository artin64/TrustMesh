"""Submit a STIX 2.1 bundle to the local Compellio BCBCTI TAXII 2.1 API and verify its TAR."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

import requests  # noqa: E402

from app.core.canonical import canonical_json  # noqa: E402
from app.integrations.compellio import CompellioClient, CompellioConfig, RegistryError  # noqa: E402

TAXII = "application/taxii+json;version=2.1"
MAX_RESPONSE_BYTES = 2_000_000
LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def _validate_url(url: str, allow_http: bool) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password \
            or parts.query or parts.fragment:
        raise ValueError("URLs must be http(s), and cannot contain credentials, query strings or fragments.")
    if parts.scheme == "http" and parts.hostname not in LOOPBACK and not allow_http:
        raise ValueError("Plain HTTP is allowed only for localhost unless --allow-insecure-http is set.")
    return url.rstrip("/")


def _request(session: requests.Session, method: str, url: str, *, body: dict | None = None,
             allow_status: tuple[int, ...] = (200,)) -> tuple[dict, requests.Response]:
    headers = {"Accept": TAXII}
    if body is not None:
        headers["Content-Type"] = TAXII
    try:
        response = session.request(method, url, json=body, headers=headers, timeout=(5, 20),
                                   allow_redirects=False, stream=True)
    except requests.exceptions.RequestException as exc:
        raise RuntimeError(f"Request to {urlsplit(url).netloc} failed.") from exc
    if response.is_redirect or response.status_code not in allow_status:
        status = response.status_code
        response.close()
        raise RuntimeError(f"{method} {urlsplit(url).path} returned HTTP {status}.")
    try:
        declared = response.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
            raise RuntimeError("BCBCTI response exceeded the 2 MB safety limit.")
        chunks, total = [], 0
        for chunk in response.iter_content(chunk_size=8192):
            total += len(chunk)
            if total > MAX_RESPONSE_BYTES:
                raise RuntimeError("BCBCTI response exceeded the 2 MB safety limit.")
            chunks.append(chunk)
        try:
            data = json.loads(b"".join(chunks).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError("BCBCTI returned invalid JSON.") from exc
        if not isinstance(data, dict):
            raise RuntimeError("BCBCTI returned a JSON value instead of an object.")
        return data, response
    except Exception:
        response.close()
        raise


def _load_objects(path: Path) -> list[dict]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Could not read a JSON STIX bundle from {path}.") from exc
    if not isinstance(document, dict) or not isinstance(document.get("objects"), list) or not document["objects"]:
        raise ValueError("Input must be a TAXII envelope containing a non-empty 'objects' array.")
    objects = document["objects"]
    seen = set()
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("spec_version") != "2.1":
            raise ValueError("Every submitted STIX object must be a JSON object with spec_version 2.1.")
        object_id, object_type = obj.get("id"), obj.get("type")
        if not isinstance(object_type, str) or not isinstance(object_id, str) \
                or not object_id.startswith(object_type + "--") or object_id in seen:
            raise ValueError("Every STIX object must have a unique STIX identifier.")
        seen.add(object_id)
    return objects


def _manifest_entries(session: requests.Session, base: str) -> list[dict]:
    manifest, response = _request(session, "GET", base + "/api/collections/default/manifest")
    response.close()
    entries = manifest.get("objects")
    if not isinstance(entries, list):
        raise RuntimeError("BCBCTI manifest does not contain an objects array.")
    return [x for x in entries if isinstance(x, dict)]


def _wait_for_manifest(session: requests.Session, base: str, status_id: str, object_ids: set[str],
                       timeout: int, interval: float) -> dict[str, dict]:
    deadline = time.monotonic() + timeout
    status_url = base + "/api/status/" + quote(status_id, safe="")
    while time.monotonic() < deadline:
        status, response = _request(session, "GET", status_url)
        response.close()
        state = str(status.get("status", "")).strip().lower()
        failures = status.get("failure_count", 0)
        if isinstance(failures, int) and not isinstance(failures, bool) and failures > 0:
            raise RuntimeError("BCBCTI reported a failed object registration; inspect its status endpoint.")
        if state in {"failed", "failure", "error", "rejected"}:
            raise RuntimeError("BCBCTI reported a failed submission; inspect its status endpoint.")

        entries = _manifest_entries(session, base)
        found = {entry.get("id"): entry for entry in entries if entry.get("id") in object_ids}
        if object_ids.issubset(found) and state in {"complete", "completed", "success", "succeeded"}:
            return found
        time.sleep(interval)
    raise TimeoutError("Timed out waiting for all submitted objects to appear in the TAXII manifest.")


def _taxii_object(session: requests.Session, base: str, object_id: str) -> dict:
    url = base + "/api/collections/default/objects/" + quote(object_id, safe="-")
    result, response = _request(session, "GET", url)
    response.close()
    objects = result.get("objects")
    if isinstance(objects, list):
        for obj in objects:
            if isinstance(obj, dict) and obj.get("id") == object_id:
                return obj
    if result.get("id") == object_id:
        return result
    raise RuntimeError("BCBCTI did not return the submitted STIX object by its identifier.")


def _verify_stix_artifact(tar_data: dict, original_object: dict) -> str:
    bundle = tar_data.get("bundle")
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    artifacts = [obj for obj in objects if isinstance(obj, dict) and obj.get("type") == "artifact"] \
        if isinstance(objects, list) else []
    if len(artifacts) != 1:
        raise RuntimeError("The BCBCTI TAR did not contain exactly one STIX Artifact Object.")
    hashes = artifacts[0].get("hashes")
    artifact_hash = hashes.get("SHA-256") if isinstance(hashes, dict) else None
    expected = hashlib.sha256(canonical_json(original_object)).hexdigest()
    if not isinstance(artifact_hash, str) or artifact_hash.lower() != expected:
        raise RuntimeError("The STIX Artifact hash does not match the canonical submitted STIX object.")
    return expected


def run(args: argparse.Namespace) -> int:
    objects = _load_objects(Path(args.file))
    bcbcti = _validate_url(args.bcbcti_url, args.allow_insecure_http)
    registry_url = _validate_url(args.registry_url, args.allow_insecure_http)
    rpc_url = _validate_url(args.blockchain_rpc_url, args.allow_insecure_http)
    if not args.confirm:
        print(f"Validated {len(objects)} STIX 2.1 object(s). No network requests made; rerun with --confirm to submit.")
        return 0

    session = requests.Session()
    session.trust_env = False
    submit_body = {"objects": objects}
    status, response = _request(session, "POST", bcbcti + "/api/collections/default/objects",
                                body=submit_body, allow_status=(202,))
    response.close()
    status_id = status.get("id")
    if not isinstance(status_id, str) or not status_id:
        raise RuntimeError("BCBCTI accepted the request without returning the documented status identifier.")

    ids = {obj["id"] for obj in objects}
    entries = _wait_for_manifest(session, bcbcti, status_id, ids, args.timeout_seconds, args.poll_seconds)

    registry_cfg = CompellioConfig(base_url=registry_url, blockchain_rpc_url=rpc_url,
                                   allow_insecure_http=args.allow_insecure_http)
    registry_client = CompellioClient(registry_cfg)
    results = []
    for obj in objects:
        entry = entries[obj["id"]]
        tar_id = entry.get("x_bcbcti_registry_tar_id")
        version = entry.get("x_bcbcti_registry_version_id")
        if isinstance(version, str) and version.isdigit():
            version = int(version)
        if not isinstance(tar_id, str) or not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise RuntimeError(f"TAXII manifest entry for {obj['id']} lacks a TAR id or version.")
        tar = registry_client.read_record(tar_id, version)
        payload_hash = hashlib.sha256(canonical_json(tar.data)).hexdigest()
        expected_checksum = "0x" + payload_hash
        blockchain_checksum = registry_client.read_on_chain_checksum(tar_id, version)
        if tar.checksum != expected_checksum or blockchain_checksum != expected_checksum:
            raise RuntimeError(f"TAR checksum verification failed for {obj['id']}.")
        stix = _taxii_object(session, bcbcti, obj["id"])
        artifact_hash = _verify_stix_artifact(tar.data, stix)
        results.append({"stix_id": obj["id"], "tar_id": tar_id, "tar_version": version,
                        "tar_payload_checksum": expected_checksum, "blockchain_checksum": blockchain_checksum,
                        "stix_artifact_sha256": artifact_hash, "verified": True})

    print(json.dumps({"bcbcti_status_id": status_id, "objects": results}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", help="Path to a JSON document with a non-empty TAXII 'objects' array")
    parser.add_argument("--bcbcti-url", default=os.environ.get("BCBCTI_BASE_URL", "http://localhost:8081"))
    parser.add_argument("--registry-url", default=os.environ.get("COMPELLIO_BASE_URL", "http://localhost:6060"))
    parser.add_argument("--blockchain-rpc-url", default=os.environ.get("COMPELLIO_BLOCKCHAIN_RPC_URL", "http://localhost:8545"))
    parser.add_argument("--allow-insecure-http", action="store_true", help="Allow HTTP to non-loopback hosts on a private dev network")
    parser.add_argument("--confirm", action="store_true", help="Submit to BCBCTI and create real Registry TAR records")
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    args = parser.parse_args(argv)
    if args.timeout_seconds < 1 or args.poll_seconds <= 0:
        parser.error("timeout must be positive and poll interval must be greater than zero")
    try:
        return run(args)
    except (RegistryError, RuntimeError, TimeoutError, ValueError) as exc:
        print(f"BCBCTI verification failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
