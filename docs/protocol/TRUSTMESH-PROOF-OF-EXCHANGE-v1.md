# TRUSTMESH Proof-of-Exchange Profile v1

**Status:** Repository profile describing the current implementation; not an IETF standard or a promise of wire compatibility with COSE, SCITT, or another protocol.  
**Profile revision:** 1.0  
**Source baseline:** implementation in this repository as of 2026-12-09.

This document records existing signed and Registry payloads. It does not define replacement payloads. The current wire structures, RFC 8785/JCS bytes, Ed25519 signing procedure, Merkle algorithm, database records, and API workflow remain authoritative. Any future meaning-changing structure requires a new schema version and a verifier that continues to support this profile.

## 1. Exchange model and claims

An exchange binds one sender organization, one receiving organization, and one immutable version of an Evidence Capsule. The receiver is the organization notified on the incident. The sender must share every Capsule item with that receiver before the package can be fetched. Receiver verification requires the exact full item set in the Capsule version; this profile does not implement arbitrary subset or field-level selective disclosure.

| Statement | Made by | What it establishes | What it does not establish |
|---|---|---|---|
| Capsule manifest and Registry record | TrustMesh records a Capsule version; Compellio stores and returns a versioned TAR/checksum | A particular canonical manifest/root was submitted and the same Registry version and checksum can be read back | That the evidence is true, that a human authored it, or that a trusted timestamp service witnessed creation |
| Sender commitment | Sender's registered Ed25519 key signs the canonical commitment | That the key signed a statement naming the exact Capsule/version, manifest/root and receiver | That the receiver downloaded or accepted the package; legal identity or legal non-repudiation |
| Receiver verification summary | Receiver client reports hashes/sizes for each received item; TrustMesh checks them against the sealed manifest and includes the summary digest in the receipt | Which expected/received byte checks the receiver chose to attest to | Independent measurement of the receiver's device by the server; raw evidence bytes are not sent back in the receipt API |
| Receiver receipt | Receiver's registered Ed25519 key signs the receipt payload | That the key signed ACCEPTED or REJECTED with a digest of the exact verification summary and the referenced anchors | That the registered key proves the human's legal identity or that acceptance is legally binding |
| Compellio/chain read-back | Compellio Registry and the configured checksum contract return values for an exact TAR version | That the queried version's returned payload/checksum agrees with the expected JCS SHA-256, subject to trust in the Registry/chain configuration and response | The truth, completeness, or origin of the underlying evidence |
| Auditor result | Independent CLI derives checks from the exported bundle and optional live sources | The bundle's included signatures, inventory, files, Merkle commitments and internal anchor claims are consistent; `--live` additionally re-reads included TARs/checksums | That offline bundle fields claiming Registry state are themselves genuine without live reads |

An absent receipt means **no receiver receipt recorded**. It means neither acceptance nor rejection. A Registry/RPC outage is unavailable verification, not evidence tampering. A signed REJECTED receipt is an explicit receiver statement and remains distinct from no receipt.

## 2. Common encoding and cryptographic rules

- JSON signed by a TrustMesh organization key is canonicalized using the existing RFC 8785 JSON Canonicalization Scheme implementation (`canonical_json`). Ordinary JSON serialization is not interchangeable.
- Organization signatures use Ed25519. The payload signature is over the JCS bytes of the inner commitment or receipt object, not the surrounding Compellio TAR wrapper.
- Public keys are 32-byte, unpadded base64url. Signatures are 64-byte, unpadded base64url.
- A key identifier is `urn:trustmesh:key:ed25519:<lowercase SHA-256 hex of the 32 raw public-key bytes>`.
- Registry payload digests are `SHA-256(JCS(complete Registry payload))`. The expected Compellio checksum is the same lowercase digest with `0x` prefix. The exact Registry TAR version and exact returned payload are compared; the chain checksum is queried for that TAR/version.
- Evidence file hashes are SHA-256 over original file bytes. Filenames and browser display strings are not hashed in place of bytes.
- Merkle algorithm: `trustmesh-merkle-sha256-v1`. Leaves are sorted by case-sensitive `evidenceVersionId`. Leaf hash is `SHA-256(0x00 || JCS(leaf))`; parent hash is `SHA-256(0x01 || left_digest || right_digest)`. An unpaired node is promoted unchanged. Proofs include the item identity, leaf index/count, leaf hash, and ordered sibling/promote steps. Empty Capsules cannot be sealed.
- The Registry write worker is sequential and uses the existing durable outbox. This profile does not add a second registry or parallel TAR writer.

## 3. Object A — Evidence Capsule Registry record

**Purpose:** anchors the exact sealed Capsule version's manifest digest and Merkle root before a handover can be created.  
**Registry type/schema:** `trustmesh.evidence-capsule`, outer `schemaVersion: "1.0"`.  
**Organization signature:** none. The payload is created by TrustMesh and its JCS SHA-256/checksum is verified through Compellio and the configured chain path.

Current payload shape (values shown by type, not a sample record):

```json
{
  "type": "trustmesh.evidence-capsule",
  "schemaVersion": "1.0",
  "recordId": "<registry-record UUID>",
  "capsule": {
    "capsuleId": "<capsule UUID>",
    "version": 1,
    "merkle": {"algorithm": "trustmesh-merkle-sha256-v1", "root": "<lowercase SHA-256 hex>"},
    "manifestSha256": "<lowercase SHA-256 hex>",
    "evidenceCount": 1
  },
  "reference": {"incidentReference": "<incident reference>", "organizationId": "<sender organization UUID>"},
  "recordedAt": "<UTC timestamp string>"
}
```

`recordId` identifies the TrustMesh Registry record, while Compellio returns a separate TAR ID and version. `recordedAt` is application-supplied data, not a trusted timestamp. No evidence bytes, filenames, titles, descriptions, or incident narrative are included. `incidentReference` and UUIDs remain metadata that can be sensitive in some deployments.

The sealed manifest schema is `trustmesh.evidence-capsule-manifest.v1`. It contains `capsuleId`, `incidentReference`, `version`, `merkleAlgorithm`, `merkleRoot`, `evidenceCount`, `sealedAt`, and ordered `items` entries containing a `leaf` plus `leafHash`. The leaf schema is `trustmesh.evidence-capsule-leaf.v1` and contains `capsuleId`, `incidentReference`, `evidenceId`, `evidenceVersionId`, `evidenceVersion`, `sha256`, and `sizeBytes`. The manifest digest is SHA-256 over JCS of the complete manifest.

**Verification:** rebuild the tree from all manifest leaves, validate leaf hashes/order/count, compare the computed manifest digest and Merkle root with the immutable Capsule version, then verify the exact Registry TAR ID/version, complete returned payload, Registry checksum and chain checksum.  
**Failure states:** pending/unavailable, invalid response, payload/checksum mismatch, or verified exact-version read-back. A pending Registry write is not an anchor.

## 4. Object B — Sender commitment

**Purpose:** the sender's cryptographic statement of what it commits to send and to which organization.  
**Signed schema:** `trustmesh.handover-commitment.v1`; purpose `trustmesh:handover:v1`.  
**Signature:** Ed25519 over JCS of the exact inner `commitment` object.  
**Key/organization binding:** `senderKeyId` must be active, proof-of-possession verified, and registered to `senderOrganizationId` when the API accepts the signature. Proof-of-possession challenges are one-use and expire after five minutes. The offline bundle carries the key ID/public key/signature and checks that the key ID derives from the public key; it does not carry a portable signed proof-of-possession or independent legal-entity identity credential.

Inner payload fields (exact current field names):

```json
{
  "schema": "trustmesh.handover-commitment.v1",
  "purpose": "trustmesh:handover:v1",
  "handoverId": "<handover UUID>",
  "capsuleId": "<capsule UUID>",
  "capsuleVersion": 1,
  "senderOrganizationId": "<sender organization UUID>",
  "receiverOrganizationId": "<receiver organization UUID>",
  "manifestSha256": "<lowercase SHA-256 hex>",
  "merkleAlgorithm": "trustmesh-merkle-sha256-v1",
  "merkleRoot": "<lowercase SHA-256 hex>",
  "evidenceItemCount": 1,
  "senderKeyId": "urn:trustmesh:key:ed25519:<hex>",
  "issuedAt": "<UTC timestamp string>",
  "nonce": "<base64url random value>"
}
```

The Compellio wrapper is `type: "trustmesh.handover-commitment"`, `schemaVersion: "1.0"`, `recordId` equal to `handoverId`, and includes the exact `commitment` plus `signature: {algorithm, keyId, publicKey, value}`. The commitment digest referred to by the receipt is `SHA-256(JCS(commitment))`.

`issuedAt` is generated from the TrustMesh application clock but remains a signer-asserted field for an external verifier; it is not a trusted timestamp. The sender nonce is unique in the TrustMesh database and prevents accidental/replayed handover identity reuse; the sender commitment has no protocol expiry. A sender signature can be retried idempotently for the same draft/signature; a changed payload invalidates that signature. The idempotency key is scoped to the sender organization and is not part of the signed payload.

**Verification:** check supported schema/purpose, key-id derivation, Ed25519 signature over JCS, organization/handover/Capsule/receiver binding, exact Capsule manifest/root/count/version, and exact sender-commitment Registry TAR read-back.  
**Failure states:** unsigned draft, pending Registry, signature or binding mismatch, invalid anchor, unavailable Registry/chain, revoked handover, or a valid anchored commitment awaiting the receiver. A valid commitment alone does not prove delivery.

## 5. Object C — Receiver verification summary

**Purpose:** captures the receiver client's per-item byte measurements and TrustMesh's comparison with the sealed manifest before a receipt is signed.  
**Schema:** `trustmesh.receiver-verification-summary.v1`.  
**Signature:** no separate signature; its SHA-256/JCS digest is included in and therefore bound by the receiver-signed receipt.

The current object contains:

- `decision`: `ACCEPTED` or `REJECTED`.
- `items`: one entry for every exact Capsule `evidenceVersionId`, containing `evidence_id`, `evidence_version_id`, `expected_sha256`, `received_sha256`, `expected_size_bytes`, `received_size_bytes`, `error_code`, `merkle_proof`, and `file_integrity`.
- `checks`: the current implementation records `manifest`, `merkle_tree`, `sender_signature`, `capsule_registry`, and `commitment_registry` results.
- `rejection_reason`: the receiver's reason for REJECTED, otherwise null.

The receiver browser fetches the authenticated file bytes, computes SHA-256 and size over the same `ArrayBuffer` it offers for download, and submits those measurements. TrustMesh re-derives the complete expected item set from the sealed Capsule and rejects missing, duplicate, or extra item identities. The backend verifies the expected Merkle inclusion proofs and compares submitted size/hash. For ACCEPTED, every item must match and carry no download error. REJECTED may record item failures. The server does not receive a second copy of the evidence bytes from the receiver during receipt preparation.

The digest is `SHA-256(JCS(summary))`. The current API does not expose selective disclosure: a receiver submits one result per Capsule leaf. The sender should create a recipient-scoped Capsule containing only intended disclosure items.

## 6. Object D — Receiver receipt

**Purpose:** the receiving organization's signed ACCEPTED/REJECTED statement, bound to the exact exchange, verification summary, and the Capsule plus sender Registry anchors.  
**Signed schema:** `trustmesh.handover-receipt.v1`; purpose `trustmesh:handover-receipt:v1`.  
**Signature:** Ed25519 over JCS of the exact inner receipt payload using the receiver's active proof-of-possession key registered to `receiverOrganizationId`.

The current payload fields are:

```json
{
  "schema": "trustmesh.handover-receipt.v1",
  "purpose": "trustmesh:handover-receipt:v1",
  "receiptId": "<receipt UUID>",
  "handoverId": "<handover UUID>",
  "capsuleId": "<capsule UUID>",
  "capsuleVersion": 1,
  "senderOrganizationId": "<sender organization UUID>",
  "receiverOrganizationId": "<receiver organization UUID>",
  "manifestSha256": "<lowercase SHA-256 hex>",
  "merkleRoot": "<lowercase SHA-256 hex>",
  "senderCommitmentSha256": "<SHA-256 of JCS sender commitment>",
  "senderSignatureSha256": "<SHA-256 of ASCII base64url sender signature text>",
  "senderRegistryTarId": "<Compellio TAR ID>",
  "senderRegistryTarVersion": 1,
  "senderRegistryChecksum": "<checksum>",
  "senderBlockchainChecksum": "<checksum>",
  "capsuleRegistryTarId": "<Compellio TAR ID>",
  "capsuleRegistryTarVersion": 1,
  "capsuleRegistryChecksum": "<checksum>",
  "capsuleBlockchainChecksum": "<checksum>",
  "receiverKeyId": "urn:trustmesh:key:ed25519:<hex>",
  "outcome": "ACCEPTED",
  "verificationSummarySha256": "<SHA-256 of JCS receiver summary>",
  "issuedAt": "<UTC timestamp string>",
  "expiresAt": "<UTC timestamp string>",
  "nonce": "<base64url random value>"
}
```

The receipt signing challenge is valid for 15 minutes according to the server's stored challenge creation time. The payload includes `issuedAt`, `expiresAt`, and a random nonce; these values do not create a trusted timestamp. An already signed historic receipt remains a verifiable signed statement after its signing challenge expires. The receipt API prevents a second receipt transition for the same handover and revalidates that the summary digest, outcome, organization IDs, Capsule version, key, and all referenced anchors still match before queuing the receipt TAR.

The Compellio wrapper is `type: "trustmesh.handover-receipt"`, `schemaVersion: "1.0"`, `recordId` equal to `receiptId`, includes `handoverId`, the exact `receipt`, and `signature: {algorithm, keyId, publicKey, value}`. The receipt does not self-reference its own TAR ID/version/checksum; those are independently represented by the receipt Registry read-back in the exported bundle.

**Verification:** check supported receipt schema/purpose, Ed25519 signature, key ID/public key, exact handover/Capsule/organization/manifest/root binding, `senderCommitmentSha256`, `verificationSummarySha256`, outcome/item consistency, and all sender/Capsule anchor IDs, versions, and checksums. Then verify the separate receipt TAR exact version and chain checksum.  
**Failure states:** no receipt, expired unsigned challenge, invalid signature, failed ACCEPTED item, changed anchor, pending receipt TAR, mismatch, unavailable Registry/RPC, anchored ACCEPTED, or anchored REJECTED. No receipt is not rejection.

## 7. Object E — Independent verification bundle

**Bundle schema:** `trustmesh.handover-verification-bundle.v1`.  
**Purpose:** portable input for the independent Python verifier. It is exported from the application database but verification of local signatures/files/proofs does not require that database.

The JSON contains:

- `generated_at`: application-generated export time; not trusted.
- `handover`: exact handover IDs/organizations/status, sender commitment and signature/public-key, Capsule/sender/receipt anchor observations, receiver verification summary, and receiver receipt/signature when present.
- `capsule`: Capsule ID/version, full canonical `manifest`, `manifest_sha256`, `merkle_algorithm`, `merkle_root`, `evidence_count`, and `items` with each full `leaf`, inclusion `proof`, and filename.
- `registry_readbacks`: observed `capsule`, `sender_commitment`, and optional `receiver_receipt` Registry payload/TAR/version/checksum observations.
- `verification_scope`: description of offline versus `--live` verification.

The JSON bundle does not embed raw evidence bytes. The auditor accepts a separate directory of downloaded evidence files, requires the exact complete item set, hashes the file bytes, reports missing/modified/unexpected files, rebuilds the tree, verifies proofs/signatures/bindings, and checks consistency of the exported anchor claims. Those anchor values remain claims in offline mode. `--live` is needed to re-read each included exact TAR version and on-chain checksum through configured Compellio/chain clients.

Current CLI outcomes include `PENDING`, `INCOMPLETE`, `INVALID_BUNDLE`, `FAILED`, `UNAVAILABLE`, `OFFLINE_PROOF_VALID`, `VERIFIED`, and `REJECTED`. `VERIFIED` requires the complete requested live anchor reads; offline success is `OFFLINE_PROOF_VALID`. For REJECTED, the verifier can validate the receiver's signed rejection and summary without treating it as acceptance.

## 8. Exchange state and timestamp semantics

The application handover status progresses through `draft` → `pending_registry` → `pending_acknowledgment` → `receipt_pending_registry` → `accepted` or `rejected`. Invalid proof/anchor results can produce `verification_incomplete`; sender revocation is `revoked`. The app only advances based on its existing exact-version Registry and checksum observations. Opening a page or downloading a file alone does not constitute a receipt.

Keep these clocks distinct:

- Capsule manifest `sealedAt` and Registry `recordedAt` are application data.
- Commitment/receipt `issuedAt` are signed assertions generated from application time.
- `signed_at`/`receiver_signed_at` are application observations of API processing.
- `readback_verified_at` is an application observation of a Registry/chain check.
- A blockchain block time is not currently embedded in the commitment/receipt and is not claimed as a trusted timestamp by this profile.

The current Compellio flow verifies a checksum for a TAR version. It does not by itself prove evidence truth or a qualified legal delivery timestamp.

## 9. Compatibility and disclosure policy

- Existing `trustmesh.handover-commitment.v1`, `trustmesh.handover-receipt.v1`, Capsule manifest/leaf v1, and Merkle `trustmesh-merkle-sha256-v1` are retained byte-for-byte.
- Never add or rename fields in an already signed object while continuing to call it the same schema if the meaning changes. A new schema version must keep a verifier path for historical versions and have explicit compatibility/regression tests.
- A receiver verifies the full exact Capsule inventory. The supported competition flow is a Capsule created specifically for the recipient with only intended items.
- No arbitrary subset proof, field-level selective disclosure, SD-JWT, COSE Sign1/Receipts, SCITT conformance, fair exchange, legal non-repudiation, eIDAS-qualified service, or post-quantum security is implemented by this profile.
- Do not put evidence content, personal data, incident narrative, private keys, or credentials in Registry/chain payloads. Hashes and identifiers may still reveal information when values are guessable or correlated.
- The Ed25519 key registration flow proves control of a key in a TrustMesh organization workflow. It does not independently establish the legal identity of the organization or human operator.

## 10. Implementation map and verification evidence

| Profile element | Source of truth |
|---|---|
| Capsule leaf/manifest/seal/verification | `backend/app/modules/capsules/service.py` |
| Merkle/JCS | `backend/app/core/merkle.py`, `backend/app/core/canonical.py` |
| Capsule TAR object | `backend/app/integrations/compellio/payloads.py` |
| Commitment/receipt state and TAR wrappers | `backend/app/modules/handovers/service.py` |
| Key ID, encoding and signature verification | `backend/app/modules/handovers/signatures.py` |
| Durable outbox and exact version read-back | `backend/app/modules/registry/service.py`, `backend/app/worker.py`, `backend/app/integrations/compellio/client.py` |
| Portable export and independent verifier | `backend/app/modules/handovers/service.py`, `scripts/verify_handover_bundle.py` |
| Sender/receiver UX and actual local byte hashing | `frontend/src/pages/Handovers.tsx` |

Current local evidence is recorded in [VERIFICATION-STATUS](../VERIFICATION-STATUS.md), [TESTING](../TESTING.md), and the [adversarial report](../ADVERSARIAL-VERIFICATION-REPORT.md). The 2026-12-12 backend suite passed 254 tests and 10 subtests with two known SQLite/Alembic reflection warnings. Migration `0008 (head)` is applied to the existing local PostgreSQL database. A two-organization synthetic exchange passed on Compose PostgreSQL, Compellio DCAP.Web v0.0.9, and Anvil; all three exact-version TAR reads matched JCS, Registry and chain checksums, and the independent live auditor returned `VERIFIED`. Live copies with changed, missing and unlisted files were rejected or marked incomplete. The live results are specific to the local challenge stack; production, BCBCTI submission, PostgreSQL-specific tenant isolation and independent security review remain unverified.
