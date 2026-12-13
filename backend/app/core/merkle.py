"""Deterministic, domain-separated Merkle commitments for Evidence Capsules.

Algorithm ``trustmesh-merkle-sha256-v1``:
* leaves are sorted by their unique, case-sensitive ``evidenceVersionId``;
* leaf = SHA-256(0x00 || RFC 8785 JCS(leaf object));
* parent = SHA-256(0x01 || left digest bytes || right digest bytes);
* an unpaired final node at a level is promoted unchanged (not duplicated);
* the empty tree root is SHA-256(0x02); capsules themselves cannot seal empty trees;
* hashes are lowercase hexadecimal strings in serialized proofs.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from app.core.canonical import canonical_json

ALGORITHM = "trustmesh-merkle-sha256-v1"
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
EMPTY_ROOT = hashlib.sha256(b"\x02").hexdigest()


def hash_leaf(value: Mapping[str, Any]) -> str:
    return hashlib.sha256(b"\x00" + canonical_json(dict(value))).hexdigest()


def hash_parent(left: str, right: str) -> str:
    if not _HASH_RE.fullmatch(left) or not _HASH_RE.fullmatch(right):
        raise ValueError("Merkle node hashes must be 32-byte lowercase hexadecimal values")
    return hashlib.sha256(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


@dataclass(frozen=True)
class MerkleTree:
    root: str
    leaves: tuple[dict[str, Any], ...]
    leaf_hashes: tuple[str, ...]
    layers: tuple[tuple[str, ...], ...]

    @property
    def count(self) -> int:
        return len(self.leaves)

    def proof(self, evidence_version_id: str) -> dict[str, Any]:
        try:
            index = next(i for i, leaf in enumerate(self.leaves)
                         if leaf["evidenceVersionId"] == evidence_version_id)
        except StopIteration as exc:
            raise KeyError("evidence version is not a leaf in this tree") from exc
        siblings: list[dict[str, str]] = []
        cursor = index
        for layer in self.layers[:-1]:
            if cursor % 2:
                siblings.append({"side": "left", "hash": layer[cursor - 1]})
            elif cursor + 1 < len(layer):
                siblings.append({"side": "right", "hash": layer[cursor + 1]})
            else:
                siblings.append({"side": "promote"})
            cursor //= 2
        return {
            "algorithm": ALGORITHM,
            "evidenceVersionId": evidence_version_id,
            "leafHash": self.leaf_hashes[index],
            "leafIndex": index,
            "leafCount": self.count,
            "siblings": siblings,
        }


def build_tree(leaves: Iterable[Mapping[str, Any]]) -> MerkleTree:
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for source in leaves:
        leaf = dict(source)
        identity = leaf.get("evidenceVersionId")
        if not isinstance(identity, str) or not identity or len(identity) > 128:
            raise ValueError("each leaf needs a non-empty evidenceVersionId")
        if identity in seen:
            raise ValueError("duplicate evidenceVersionId in Merkle leaves")
        seen.add(identity)
        # Fail at construction time for data that cannot be canonically represented.
        canonical_json(leaf)
        normalized.append(leaf)
    normalized.sort(key=lambda item: item["evidenceVersionId"])
    leaf_hashes = tuple(hash_leaf(leaf) for leaf in normalized)
    if not leaf_hashes:
        return MerkleTree(EMPTY_ROOT, (), (), ())
    layers: list[tuple[str, ...]] = [leaf_hashes]
    current = leaf_hashes
    while len(current) > 1:
        next_level = tuple(
            hash_parent(current[i], current[i + 1]) if i + 1 < len(current) else current[i]
            for i in range(0, len(current), 2)
        )
        layers.append(next_level)
        current = next_level
    return MerkleTree(current[0], tuple(normalized), leaf_hashes, tuple(layers))


def verify_proof(leaf: Mapping[str, Any], proof: Mapping[str, Any], expected_root: str) -> bool:
    """Verify a proof without trusting its claimed index, count, or leaf hash."""
    try:
        if proof.get("algorithm") != ALGORITHM or not _HASH_RE.fullmatch(expected_root):
            return False
        identity = leaf.get("evidenceVersionId")
        count, index = proof.get("leafCount"), proof.get("leafIndex")
        steps = proof.get("siblings")
        if (not isinstance(identity, str) or proof.get("evidenceVersionId") != identity
                or not isinstance(count, int) or isinstance(count, bool) or count < 1
                or not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < count
                or not isinstance(steps, list)):
            return False
        current = hash_leaf(leaf)
        if proof.get("leafHash") != current:
            return False
        width, cursor, step_index = count, index, 0
        while width > 1:
            if step_index >= len(steps) or not isinstance(steps[step_index], dict):
                return False
            step = steps[step_index]
            if cursor % 2:
                if step.get("side") != "left" or not isinstance(step.get("hash"), str):
                    return False
                current = hash_parent(step["hash"], current)
            elif cursor + 1 < width:
                if step.get("side") != "right" or not isinstance(step.get("hash"), str):
                    return False
                current = hash_parent(current, step["hash"])
            else:
                if set(step) != {"side"} or step.get("side") != "promote":
                    return False
            cursor //= 2
            width = (width + 1) // 2
            step_index += 1
        return step_index == len(steps) and current == expected_root
    except (KeyError, TypeError, ValueError, OverflowError):
        return False
