# TrustMesh — BlockJump Challenge 3 report

**Cyber Evidence Infrastructure on the Compellio Registry API** · Updated 2026-12-12  
The report distinguishes current implementation, automated evidence, local live-service verification, and open production work. It is intended to remain within the organizer's four-page maximum.

**Applicant:** TRUSTMESH project name only; applicant identity pending.  
**Members and roles:** Not supplied; owner to complete.  
**Contact email:** Not supplied; owner to complete.  
**Code repository:** No remote URL configured; owner to publish/share and insert the reviewer link.  
**Demo video:** Not recorded; the live workflow is now verified locally and still needs an operator-recorded demonstration.

## 1. Scope and functionality · 70%

When two organizations handle a cyber incident together, each needs to establish what the sender committed, whether the received bytes match, and whether the receiver accepted or rejected the transfer. A file hash alone proves none of the recipient's decision. TrustMesh is designed to make the exchange independently checkable.

A sender places exact evidence versions in an Evidence Capsule. TrustMesh hashes the original bytes with SHA-256, creates a canonical manifest and Merkle proofs, and lets an organization-owned Ed25519 key sign a commitment naming the intended receiver and Capsule version. The receiver downloads and checks the exact files, then can sign an `ACCEPTED` or `REJECTED` receipt. Compellio Registry records anchor the Capsule, sender commitment and receiver receipt. A separate auditor checks the exported exchange without depending on the TrustMesh database.

**Local live verification, 2026-12-12:** two temporary organizations exchanged a non-empty 175-byte synthetic PDF using the local Compose PostgreSQL database, Compellio DCAP.Web v0.0.9, and Anvil. The receiver recomputed the evidence hash and signed `ACCEPTED`. Capsule verification, all three exact-version TAR read-backs, the matching JCS/Registry/on-chain checksums, and `verify_handover_bundle.py --live` passed; the final handover state was `accepted`, and the independent auditor returned `VERIFIED`. Separate auditor runs detected modified bytes (`FAILED`), a missing item (`INCOMPLETE`), and an unlisted item (`FAILED`). The run summary, bundle, auditor output and evidence are retained under `docs/reports/live-proof-of-exchange/`.

This is a real local integration run with synthetic evidence, not a mock response. It does not prove production availability, legal identity, factual truth of evidence, legal admissibility, or BCBCTI TAXII operation.

## 2. Market potential and adoption · 30%

The initial customer hypothesis is an incident-response provider or managed security service provider that transfers collected evidence to client organizations. Users would include incident leads, forensic analysts and the receiving SOC. A likely budget owner is a CISO or security-services director. An organization license with usage tiers or an enterprise agreement is a pricing hypothesis; no price, interviews, customer commitments, revenue, pilot or measured savings have been validated.

**Pilot proposal, not agreed:** an eight-week evaluation with one response provider and two client organizations, starting with synthetic cases. Measure package preparation and independent review time, signed receipt and Registry-read-back completion, detection of changed test bytes, and audit reproducibility against a recorded baseline. Proposed targets are hypotheses, not achieved outcomes.

## 3. Innovation, architecture and impact

TrustMesh connects **Evidence → Capsule → sender commitment → Registry proof → receiver verification → signed receipt → independent audit**. It preserves the original evidence inside private application storage; Registry records contain hashes and opaque identifiers, not evidence bytes. Exact-version Registry reads and contract checksum checks are kept separate from offline signature and file checks.

The existing React/TypeScript client and modular FastAPI service use organization-scoped authorization, Argon2id password hashing, server-side sessions, CSRF and Origin checks, append-only audit events, Ed25519 proof-of-possession, and a registration worker. The full backend suite passed **254 tests plus 10 subtests**. An additive migration, `0008`, widens the audit object-id field so complete signing-key identifiers are retained; it was applied to the existing local PostgreSQL database without resetting volumes. Frontend typecheck, API-client checks, production build, and desktop/mobile visual review passed. npm and Python lockfile audits reported zero known dependency vulnerabilities in the checked lockfiles.

These results do not constitute a production security assessment. A container image CVE scan, PostgreSQL-specific tenant-isolation matrix, independent penetration/accessibility review, production deployment, MFA/SSO, disaster-recovery rehearsal, and live BCBCTI TAXII submission remain outstanding. TrustMesh does not claim customer adoption or competition results.

## 4. Verification and remaining work

The local Docker Compose application is running at `http://localhost:8080`; the migration is at `0008 (head)`. Exact run details and boundaries are recorded in [VERIFICATION-STATUS](VERIFICATION-STATUS.md), [VERIFICATION-MATRIX](VERIFICATION-MATRIX.md), and [COMPELLIO-INTEGRATION](COMPELLIO-INTEGRATION.md). Playwright screenshots use synthetic UI fixtures and confirm visual layout/interaction only.

**Before formal submission:** provide the applicant/member/contact details, publish or share the source repository, and record the two-minute demonstration using the verified workflow. Keep the evidence synthetic unless both organizations authorize real data. Run the remaining BCBCTI, PostgreSQL isolation, container scan, production and independent review gates before representing the product as production-ready.

**Sources:** [BlockJump Challenge 3 brief and scoring](https://kutia.net/block-jump-kosovo/open-innovation-challenges/); [Compellio Registry API getting-started guide](https://kutia.net/wp-content/uploads/2026/11/BlockJump_Getting_Started_Guide_Registry_API_BCBCTI_v1.1.pdf).
