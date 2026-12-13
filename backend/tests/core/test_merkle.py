from __future__ import annotations

import pytest

from app.core.merkle import ALGORITHM, EMPTY_ROOT, build_tree, verify_proof


def leaves(count: int):
    return [
        {"evidenceVersionId": f"version-{i:04}", "sha256": f"{i:064x}", "sizeBytes": i + 1}
        for i in range(count)
    ]


@pytest.mark.parametrize("count", [1, 2, 3, 5, 257])
def test_all_inclusion_proofs_verify_for_even_odd_and_large_trees(count):
    values = leaves(count)
    tree = build_tree(values)
    assert tree.count == count
    assert len(tree.root) == 64
    for leaf in values:
        proof = tree.proof(leaf["evidenceVersionId"])
        assert proof["algorithm"] == ALGORITHM
        assert verify_proof(leaf, proof, tree.root)


def test_leaf_order_is_canonical_and_independent_of_input_order():
    values = leaves(5)
    forward = build_tree(values)
    reverse = build_tree(reversed(values))
    assert forward.root == reverse.root
    assert [x["evidenceVersionId"] for x in reverse.leaves] == sorted(x["evidenceVersionId"] for x in values)


def test_duplicate_evidence_version_ids_are_rejected():
    value = leaves(1)[0]
    with pytest.raises(ValueError, match="duplicate"):
        build_tree([value, dict(value, sha256="f" * 64)])


def test_changed_document_leaf_does_not_verify():
    tree = build_tree(leaves(2))
    leaf = leaves(2)[0]
    proof = tree.proof(leaf["evidenceVersionId"])
    changed = dict(leaf, sha256="e" * 64)
    assert not verify_proof(changed, proof, tree.root)


def test_invalid_proof_side_and_sibling_are_rejected():
    values = leaves(3)
    tree = build_tree(values)
    leaf = values[0]
    proof = tree.proof(leaf["evidenceVersionId"])
    bad_side = {**proof, "siblings": [dict(proof["siblings"][0], side="left"), *proof["siblings"][1:]]}
    bad_hash = {**proof, "siblings": [dict(proof["siblings"][0], hash="z" * 64), *proof["siblings"][1:]]}
    assert not verify_proof(leaf, bad_side, tree.root)
    assert not verify_proof(leaf, bad_hash, tree.root)


def test_missing_leaf_cannot_get_a_proof():
    tree = build_tree(leaves(2))
    with pytest.raises(KeyError):
        tree.proof("not-a-member")


def test_wrong_root_and_wrong_count_are_rejected():
    tree = build_tree(leaves(2))
    leaf = leaves(2)[0]
    proof = tree.proof(leaf["evidenceVersionId"])
    assert not verify_proof(leaf, proof, "0" * 64)
    assert not verify_proof(leaf, {**proof, "leafCount": 3}, tree.root)


def test_empty_tree_has_a_defined_domain_separated_root():
    tree = build_tree([])
    assert tree.count == 0
    assert tree.root == EMPTY_ROOT
    assert tree.layers == ()
