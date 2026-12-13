# TRUSTMESH — Proof of Exchange

**BlockJump Open Innovation Challenges 2026 · Challenge 3: Cybersecurity**  
**Team ShadowForge · Applicant: Artin Krasniqi · Contact: [artin.krasniqi@umib.net](mailto:artin.krasniqi@umib.net)**

> **TRUSTMESH aims to become Proof of Exchange — a platform that provides verifiable proof of evidence exchanges between organizations.**

Cyber incidents often require evidence to move between a response provider, its client, another security team, an insurer, or an auditor. Later, the organizations may disagree about what was declared, which evidence version was sent, whether the received files changed, or whether the receiver accepted the handover. TRUSTMESH records the exchange so its key claims can be checked independently.

## What the exchange proves

TRUSTMESH is designed to bind together the sender’s declaration, an exact Evidence Capsule version, the receiver’s own file checks, and a signed ACCEPTED or REJECTED receipt. The sender commitment and receiver receipt are recorded as separate Compellio Registry TARs. An independent auditor can verify the exported exchange bundle without trusting the TRUSTMESH database.

**Workflow:** Evidence → Capsule → sender commitment → Compellio Registry → receiver verification → signed receipt → independent audit.

1. The sender selects versioned evidence and creates an Evidence Capsule.
2. TRUSTMESH records original-byte SHA-256 measurements, a canonical manifest, Merkle root and inclusion proofs.
3. The sender creates a receiver-specific, nonce-bound commitment and signs it with an organization-bound Ed25519 key.
4. Compellio records the Capsule and sender commitment. TRUSTMESH reads back the exact TAR versions and checks the recorded checksums.
5. The receiver retrieves the files, independently recomputes their hashes, and signs an explicit ACCEPTED or REJECTED receipt.
6. A separate receipt TAR is registered and checked. An exported bundle can then be independently audited.

Original evidence files remain in the application’s private storage; the Registry receives cryptographic commitments and limited opaque metadata, not the documents themselves. A hash can show whether bytes match a commitment. It cannot establish that the evidence is factually true, identify a real-world key holder, or prove legal admissibility.

## Verified local result

On **12 December 2026**, the retained live run completed in the local Docker Compose environment using PostgreSQL, Compellio DCAP.Web v0.0.9, and local Anvil. Two temporary organizations exchanged a non-empty **175-byte synthetic PDF**. The receiver independently recomputed the evidence hash and signed ACCEPTED. The final handover state was `accepted`; Capsule verification passed; and the independent auditor returned **VERIFIED** after exact-version Registry reads and checksum comparisons.

Three distinct version-1 TARs were read back: the Capsule, sender commitment, and receiver receipt. For each record, the retained run reports a matching canonical payload hash, Registry checksum, and local Anvil contract checksum. The independent verifier also detected:

- Modified evidence bytes: **FAILED**.
- Missing expected evidence: **INCOMPLETE**.
- An unexpected evidence file: **FAILED**.

This is an executed local integration against real local Compellio services, not a mock response. It does not establish hosted Registry availability or production readiness. See [the run summary](docs/reports/live-proof-of-exchange/run-summary.json), [auditor result](docs/reports/live-proof-of-exchange/auditor-live-result.json), [adversarial results](docs/reports/live-proof-of-exchange/adversarial-live-report.json), and [verification status](docs/VERIFICATION-STATUS.md).

## Technical foundation

The existing application remains a React/TypeScript frontend and modular FastAPI service. The current implementation includes:

- Versioned evidence records, SHA-256 file measurements, immutable Evidence Capsules, canonical manifests, Merkle roots and inclusion proofs.
- RFC 8785 canonicalized, receiver-specific handover commitments and organization-bound Ed25519 signatures.
- Receiver-side file retrieval and verification, signed ACCEPTED/REJECTED receipts, and separate Registry records.
- Compellio TAR registration, exact-version read-back, checksum comparisons, and explicit separation of offline checks from live Registry checks.
- An exportable independent auditor bundle and a hash-chained audit history.
- Organization-scoped authorization, Argon2id password hashing, server-side sessions, CSRF and Origin checks, and append-only audit events.

**Recorded checks:** the backend suite passed 254 tests plus 10 subtests; the migration reached `0008 (head)` on the existing local PostgreSQL database; frontend typecheck, API-client checks, and production build passed; dependency audits reported zero known findings for the checked npm and Python lockfiles. These are scoped local results, not a security certification.

## Plan to adoption

The initial users are incident-response analysts, SOC teams, forensic personnel, cybersecurity service-delivery teams, client-side security teams, and authorized auditors. Likely buyers are a cybersecurity-services director, Head of SOC, CISO, CTO, or enterprise security-operations owner.

The first prospective account is **[InfoSoft Systems Kosovo](https://infosoftsystems-ks.com/)**. Its public portfolio includes security operations and incident-response-related services, providing a relevant discovery hypothesis. Its published sales channel is [sales@infosoftsystems-ks.com](mailto:sales@infosoftsystems-ks.com). A second prospective account is **[TESSA Sec Prishtina](https://tessa-sec.com/)**, which publicly describes managed SOC, monitoring and incident response; its published local contact is [info.sec.ks@tessa.group](mailto:info.sec.ks@tessa.group). Tessa Group’s public leadership page identifies Bujar Ibrahimi as General Manager for Tessa Sec Prishtina. These are prospective discovery targets only: no customer, partner, pilot, endorsement, or agreement is claimed, and no outreach is represented as having been sent.

A further validation route is the [Kosovo Banking Association Cyber Security Committee](https://bankassoc-kos.com/professional-committees/cyber-security-committee/), as a discovery network for understanding evidence receipt and audit requirements in regulated environments. Its published committee members and their organizations are not represented as TrustMesh customers or supporters.

A proposed **six-week pilot** would start with workflow discovery and governance, configure a controlled provider-to-client scenario, validate sender and receiver steps, then exercise independent audit and adversarial cases. Use synthetic evidence unless every participating organization formally authorizes real evidence processing. Measure evidence-preparation and review time against a baseline, inventory accuracy, receipt completion, exact-version Registry read-back, modified-file detection, and audit reproducibility. These are proposed measurements, not achieved results. An organization subscription or enterprise license with usage tiers is a commercial hypothesis; pricing and willingness to pay remain unvalidated.

## Reproduce the local application

From the repository root, create local secrets and start the app with the optional Compellio/Anvil challenge services:

```sh
python scripts/generate_secrets.py
docker compose --profile compellio-local up -d --build
```

Open `http://localhost:8080`, register, and create an organization. The local Compose profile runs the Registry API, BCBCTI and Anvil services for local evaluation. Keep the generated `.env` private. The local profile’s HTTP settings are for loopback challenge use only and must not be copied into a production configuration.

To re-run the retained bundle against the **same local Registry and Anvil state**:

```sh
python scripts/verify_handover_bundle.py docs/reports/live-proof-of-exchange/handover-bundle.json --files-dir docs/reports/live-proof-of-exchange/evidence --live
```

Without `--live`, the verifier checks the portable bundle and local files but does not claim Registry or blockchain verification. The full live smoke script creates new organizations, evidence, and Registry writes; review its safeguards before running it again. Do not reset or delete the existing Compose volumes if you need the retained local chain state.

For a manual signed handover, see [the Proof of Exchange protocol profile](docs/protocol/TRUSTMESH-PROOF-OF-EXCHANGE-v1.md), [Compellio integration guide](docs/COMPELLIO-INTEGRATION.md), and [demo guide](docs/DEMO-GUIDE.md).

## Remaining verification gates

The retained release status marks BCBCTI TAXII submission as implemented but not live-verified. A PostgreSQL-specific cross-tenant matrix, current built-container CVE scan, production deployment and recovery review, MFA/SSO, malware scanning and file-format sandboxing, application-level encryption at rest, encrypted-backup configuration and restore rehearsal, and independent security/accessibility assessments remain open or unverified. These limits do not change the scope of the successful local signed-exchange result. TRUSTMESH is not presented as production-certified or independently audited. See [security boundaries](docs/SECURITY.md), [threat model](docs/THREAT-MODEL.md), [verification matrix](docs/VERIFICATION-MATRIX.md), and [verification status](docs/VERIFICATION-STATUS.md).

## Competition documents

- [Competition report (Markdown)](docs/COMPETITION-REPORT.md)
- [Editable report (DOCX)](docs/submission/TRUSTMESH_BlockJump_Challenge3_Report.docx) — official-template Word master.
- [Print-ready report (PDF)](docs/submission/TRUSTMESH_BlockJump_Challenge3_Report.pdf) — three-page A4 export from the same Word master.
- [Submission document index](docs/submission/README.md)
- [Applicant-supplied two-minute demo video](https://drive.google.com/file/d/1Gz9QvNKG256KJyGyFjMV2Q0kwJrsCiXn/view?usp=sharing) — public accessibility not checked.

The source ZIP contains no competition demo MP4; the applicant-supplied video URL is linked above, but public access has not been checked.

## Project

- **Team:** ShadowForge
- **Applicant and sole team member:** Artin Krasniqi
- **Contact:** [artin.krasniqi@umib.net](mailto:artin.krasniqi@umib.net)
- **Repository:** [github.com/artin64/TrustMesh](https://github.com/artin64/TrustMesh)

## Official and market references

- [BlockJump Open Innovation Challenges](https://kutia.net/block-jump-kosovo/open-innovation-challenges/)
- [Compellio Registry API getting-started guide](https://kutia.net/wp-content/uploads/2026/11/BlockJump_Getting_Started_Guide_Registry_API_BCBCTI_v1.1.pdf)
- [InfoSoft Systems Kosovo — security services](https://infosoftsystems-ks.com/sq/sherbimet-zgjidhjet/)
- [TESSA Security](https://tessa-sec.com/)
- [Tessa Group leadership](https://tessa.group/)
- [Kosovo Banking Association — Cyber Security Committee](https://bankassoc-kos.com/professional-committees/cyber-security-committee/)
