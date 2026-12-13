# Adversarial Verification Report

**Baseline run date:** 2026-12-09; targeted replay regression added and run 2026-12-11. **Live evidence addendum:** 2026-12-12.  
**Baseline scope:** the signed-handover API and independent bundle verifier using repository fixtures and Registry/RPC test doubles. The current live checks are listed separately below and in [VERIFICATION-STATUS.md](VERIFICATION-STATUS.md).

## Live release-sprint verification — 2026-12-12

The real local Compose exchange completed with PostgreSQL, Compellio DCAP.Web v0.0.9 and Anvil. A 175-byte synthetic PDF was transferred between two temporary organizations. Capsule, sender commitment and receiver receipt were each read back at exact TAR version 1; payload JCS hashes matched Registry and chain checksums. The receiver signed `ACCEPTED`, the final state was `accepted`, and `scripts/verify_handover_bundle.py --live` returned `VERIFIED`. Full artifacts and exact values are retained in `docs/reports/live-proof-of-exchange/`.

The same independent auditor was run against unmodified copies of the retained package with three inventory attacks:

| Test ID | Attack | Expected | Actual | Evidence |
|---|---|---|---|---|
| POE-LIVE-NEG-001 | Append bytes to received evidence | `FAILED` | `FAILED`, file hash mismatch | `adversarial-live-report.json` |
| POE-LIVE-NEG-002 | Remove expected evidence | `INCOMPLETE` | `INCOMPLETE`, expected item missing | `adversarial-live-report.json` |
| POE-LIVE-NEG-003 | Add unlisted path | `FAILED` | `FAILED`, unexpected file identified | `adversarial-live-report.json` |

These cases are live auditor executions against bundle copies; they do not simulate signatures being changed inside the live Registry. Manifest/root substitution, invalid signatures, cross-handover replay, cross-tenant access and prohibited transitions remain automated test cases using Registry/RPC doubles. No BCBCTI submission or production test is claimed.

## Executed checks

The focused integration test creates a sender and receiver in separate organizations, seals a Capsule, signs and registers the sender commitment, receives and hashes each file, signs a receipt, reads the receipt back, exports a bundle, and invokes the independent auditor. It passed after the attack assertions below were added. The full backend suite uses SQLite and test doubles.

| Test ID | Attack / scenario | Expected result | Actual result | Evidence |
|---|---|---|---|---|
| TM-ADV-INV-001 | Remove the expected file from the evidence directory. | Report missing evidence; never claim a verified exchange. | `INCOMPLETE`; file status `incomplete`. | `test_receiver_recomputes_downloaded_files_signs_receipt_and_waits_for_registry` |
| TM-ADV-INV-002 | Supply only the exact expected file bytes and run offline. | Validate file, manifest, proofs and signatures while disclosing offline scope. | `OFFLINE_PROOF_VALID`. | Same integration test |
| TM-ADV-INV-003 | Add an unlisted nested file. | Detect the additional path and prevent a pass. | `FAILED`; reports `unlisted/extra.txt`. | Same integration test |
| TM-ADV-INV-004 | Change received bytes after the receipt was signed. | Re-hash the file and fail the accepted exchange. | `FAILED`; file status `mismatch`. | Same integration test |
| TM-ADV-MAN-001 | Substitute a field in the sealed manifest. | Detect manifest/profile inconsistency. | `FAILED`; manifest digest `mismatch`. | Same integration test |
| TM-ADV-MERKLE-001 | Substitute the exported Merkle root. | Detect root and proof disagreement. | `FAILED`; Merkle tree status `mismatch`. | Same integration test |
| TM-ADV-SIG-001 | Replace sender Ed25519 signature bytes. | Reject the sender signature. | `FAILED`; sender signature status `mismatch`. | Same integration test |
| TM-ADV-SIG-002 | Replace receiver Ed25519 receipt signature bytes. | Reject the receiver signature. | `FAILED`; receipt signature status `mismatch`. | Same integration test |
| TM-ADV-SCHEMA-001 | Keep a commitment signed under an unsupported v1 purpose. | Reject unsupported commitment profile. | `FAILED`; commitment profile status `mismatch`. | Same integration test |
| TM-ADV-REG-001 | Change the sender TAR version in a receiver-signed receipt, re-sign it with the valid receiver Ed25519 key, and update the Registry wrapper plus exported checksum claims consistently. | Detect receipt-to-anchor disagreement even when receipt signature, receipt bindings and bundle-internal checksum consistency match. | `FAILED`; receiver signature, receipt bindings and bundle consistency are `match`, while sender commitment reference is `mismatch`. | Same integration test; live Registry/chain is not involved. |
| TM-ADV-REG-002 | Export a handover whose sender commitment is still pending. | Report pending Registry state, not a tamper finding. | `PENDING`. | Same integration test |
| TM-ADV-IDOR-001 | Request another exchange and its bundle from an unrelated organization. | Return no object or bundle data. | Both requests return `404`. | Same integration test |
| TM-ADV-STATE-001 | Attempt to sign a receipt before its required handover state. | Reject the transition and keep the state unchanged. | `409 handover_not_signable`. | Same integration test |
| TM-ADV-REPLAY-001 | Retry the exact receiver signature after it was accepted for enqueue. | Allow safe idempotent retry without creating a second receipt record. | Retry returns the pending state; exactly one receipt Registry record exists. | Same integration test |
| TM-ADV-REPLAY-002 | Reuse a valid sender signature or receiver receipt signature from one handover on a different handover. | Reject both replay attempts without accepting either foreign signature; correct signatures for each exchange remain usable. | **PASS**; sender replay returns `422 sender_signature_invalid`, receiver replay returns `422 receiver_signature_invalid`, then each handover accepts its own signatures. | `test_sender_and_receiver_signatures_cannot_be_replayed_across_handovers` (SQLite/API integration fixture) |
| TM-ADV-PATH-001 | Use `*`, `../outside`, or `..\\outside` as an evidence version identifier. | Treat it as invalid; do not resolve files outside the package. | `_file_for` returns `None` for each identifier. | `test_untrusted_manifest_id_cannot_be_used_as_a_path_or_glob` |
| TM-ADV-ANCHOR-001 | Mutate the sender Registry commitment's Merkle root before receiver stage. | Do not advance the receiver to acknowledgment. | Handover becomes `verification_incomplete`. | `test_registry_commitment_mismatch_never_advances_to_receiver_acknowledgment`; Registry double |

## What the fixture-based regression run does not prove

- The local tests do not prove a real Compellio TAR write, exact-version read-back, chain checksum, or PostgreSQL migration/tenant behavior.
- The live branch returning `VERIFIED` with the local Registry/RPC double is test coverage, not live verification evidence.
- The signed version-substitution case creates an internally consistent forged bundle fixture; it proves the auditor's cross-binding check, not how a live Registry or chain responds to that rewritten TAR.
- These checks are targeted regression tests, not a penetration test or independent security audit.

## Remaining adversarial work

| Scenario | Status | Needed evidence |
|---|---|---|
| Live exact-version Registry and chain mismatch | PARTIAL | Successful matching exact-version reads are verified; a deliberate mismatch test against the live service is still outstanding. |
| PostgreSQL row-level tenant isolation / migration triggers | PARTIAL | Migration `0008 (head)` and the end-to-end PostgreSQL workflow are verified. Dedicated tenant-isolation tests and broader trigger matrix still need PostgreSQL execution. |
| Full prohibited transition matrix | PARTIAL | Exercise every invalid sender/receiver/revocation transition against the API and database. |
| Independent penetration test and security review | NOT DONE | Commission an external review before institutional deployment. |

Automated fixture results are separate from the live evidence addendum. Only the explicitly listed `LIVE` cases demonstrate that the actual local Compellio and Anvil services ran.
