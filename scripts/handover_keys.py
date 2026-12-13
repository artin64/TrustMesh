"""Generate and use TrustMesh Ed25519 handover keys without exposing private key bytes."""
from __future__ import annotations

import argparse
import csv
import getpass
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from app.core.canonical import canonical_json, strict_json_loads  # noqa: E402
from app.modules.handovers.signatures import encode_bytes, key_id  # noqa: E402


def _default_key_path(public_bytes: bytes) -> Path:
    return Path.home() / ".trustmesh" / "keys" / (key_id(public_bytes).rsplit(":", 1)[-1] + ".ed25519.pem")


def _windows_user_sid() -> str:
    result = subprocess.run(["whoami.exe", "/user", "/fo", "csv", "/nh"], check=True,
                            capture_output=True, text=True)
    rows = list(csv.reader(result.stdout.splitlines()))
    if not rows or len(rows[0]) < 2 or not rows[0][-1].startswith("S-"):
        raise RuntimeError("Could not identify the current Windows user SID.")
    return rows[0][-1]


def _restrict_path(path: Path, *, directory: bool) -> None:
    """Restrict a generated key directory/file to the current Windows account."""
    if os.name != "nt":
        if not directory:
            path.chmod(0o600)
        return
    sid = _windows_user_sid()
    grant = f"*{sid}:(OI)(CI)(F)" if directory else f"*{sid}:(F)"
    subprocess.run(["icacls.exe", str(path), "/inheritance:r", "/grant:r", grant],
                   check=True, capture_output=True, text=True)


def generate(args: argparse.Namespace) -> int:
    private = Ed25519PrivateKey.generate()
    public_bytes = private.public_key().public_bytes(serialization.Encoding.Raw,
                                                      serialization.PublicFormat.Raw)
    destination = Path(args.private_file).expanduser() if args.private_file else _default_key_path(public_bytes)
    destination.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        if not args.private_file:
            _restrict_path(destination.parent, directory=True)
        passphrase = getpass.getpass("Protect the new private key with a passphrase: ")
        confirmation = getpass.getpass("Repeat passphrase: ")
        if len(passphrase) < 12 or passphrase != confirmation:
            raise ValueError("Passphrases must match and contain at least 12 characters.")
        encoded = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.BestAvailableEncryption(passphrase.encode("utf-8")))
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
        with os.fdopen(descriptor, "wb") as output:
            output.write(encoded)
        _restrict_path(destination, directory=False)
    except Exception:
        if created:
            destination.unlink(missing_ok=True)
        raise
    print(json.dumps({"key_id": key_id(public_bytes), "algorithm": "Ed25519",
                      "public_key": encode_bytes(public_bytes), "private_key_file": str(destination)},
                     indent=2))
    return 0


def sign(args: argparse.Namespace) -> int:
    private_path = Path(args.private_file).expanduser()
    raw = private_path.read_bytes()
    passphrase = getpass.getpass("Private key passphrase: ")
    key = serialization.load_pem_private_key(raw, password=passphrase.encode("utf-8"))
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("The selected key file is not an Ed25519 private key.")
    public_bytes = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    payload_raw = Path(args.payload_file).read_bytes()
    payload = strict_json_loads(payload_raw)
    if not isinstance(payload, dict):
        raise ValueError("The payload file must contain one JSON object.")
    signature = key.sign(canonical_json(payload))
    digest = hashlib.sha256(canonical_json(payload)).hexdigest()
    print(json.dumps({"key_id": key_id(public_bytes),
                      "payload_sha256": digest,
                      "signature": encode_bytes(signature)}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    generate_parser = commands.add_parser("generate", help="create a new local Ed25519 key pair")
    generate_parser.add_argument("--private-file", help="output PEM path; defaults to ~/.trustmesh/keys")
    generate_parser.set_defaults(run=generate)
    sign_parser = commands.add_parser("sign", help="sign a canonical TrustMesh payload JSON file")
    sign_parser.add_argument("--private-file", required=True, help="local PKCS8 PEM private key")
    sign_parser.add_argument("--payload-file", required=True, help="JSON commitment returned by the API")
    sign_parser.set_defaults(run=sign)
    args = parser.parse_args()
    try:
        return args.run(args)
    except (OSError, ValueError, subprocess.CalledProcessError, RuntimeError) as exc:
        print(f"handover key operation failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
