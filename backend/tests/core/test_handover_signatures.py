import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.errors import Unprocessable
from app.core.canonical import canonical_json
from app.modules.handovers.signatures import decode_key, encode_bytes, key_id, verify_signature


def test_ed25519_signature_is_bound_to_canonical_payload():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    payload = {"z": 2, "a": "handover", "nested": {"right": True}}
    signature = encode_bytes(private.sign(canonical_json(payload)))

    assert verify_signature(encode_bytes(public), signature, {"nested": {"right": True}, "a": "handover", "z": 2})
    assert not verify_signature(encode_bytes(public), signature, {**payload, "z": 3})
    assert key_id(public).endswith(hashlib.sha256(public).hexdigest())


@pytest.mark.parametrize("invalid", ["", "a" * 42, "a" * 43 + "=", "!" * 43])
def test_public_key_encoding_is_strict(invalid):
    with pytest.raises(Unprocessable):
        decode_key(invalid)
