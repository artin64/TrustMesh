import json
from argparse import Namespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.canonical import canonical_json
from app.modules.handovers.signatures import verify_signature
from scripts import handover_keys


def test_generate_and_sign_cli_encrypts_private_key_and_emits_only_signature(tmp_path, monkeypatch, capsys):
    private_path = tmp_path / "org.ed25519.pem"
    commitment_path = tmp_path / "commitment.json"
    payload = {"schema": "trustmesh.handover-commitment.v1", "nonce": "one-time"}
    commitment_path.write_bytes(canonical_json(payload))
    answers = iter(("a sufficiently long test passphrase", "a sufficiently long test passphrase",
                    "a sufficiently long test passphrase"))
    monkeypatch.setattr(handover_keys.getpass, "getpass", lambda _prompt: next(answers))

    assert handover_keys.generate(Namespace(private_file=str(private_path))) == 0
    generated = json.loads(capsys.readouterr().out)
    encrypted_key = private_path.read_bytes()
    with pytest.raises(TypeError):
        serialization.load_pem_private_key(encrypted_key, password=None)

    assert handover_keys.sign(Namespace(private_file=str(private_path), payload_file=str(commitment_path))) == 0
    signed = json.loads(capsys.readouterr().out)
    assert signed["key_id"] == generated["key_id"]
    assert verify_signature(generated["public_key"], signed["signature"], payload)
    assert "PRIVATE KEY" not in json.dumps(generated)


def test_generate_never_overwrites_or_deletes_existing_private_key(tmp_path, monkeypatch):
    private_path = tmp_path / "existing.pem"
    private_path.write_bytes(b"keep this existing key")
    answers = iter(("another long test passphrase", "another long test passphrase"))
    monkeypatch.setattr(handover_keys.getpass, "getpass", lambda _prompt: next(answers))

    with pytest.raises(FileExistsError):
        handover_keys.generate(Namespace(private_file=str(private_path)))
    assert private_path.read_bytes() == b"keep this existing key"
