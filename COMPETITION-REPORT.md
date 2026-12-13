# TRUSTMESH — Proof of Exchange

**BlockJump Open Innovation Challenges 2026 · Challenge 3: Cybersecurity**  
**Team:** ShadowForge · **Applicant:** Artin Krasniqi · **Team size:** 1 (founder, applicant and sole member)  
**Contact:** [artin.krasniqi@umib.net](mailto:artin.krasniqi@umib.net) · **Repository:** [github.com/artin64/TrustMesh](https://github.com/artin64/TrustMesh)

> **Product statement:** TRUSTMESH aims to become Proof of Exchange — a platform that provides verifiable proof of evidence exchanges between organizations.

This report follows the official **70% Scope and Functionality / 30% Plan to Adoption** criteria. It distinguishes the retained local live result from prospective market plans and unverified production work. It is designed to remain within the four-page report limit.

## 1. Scope and Functionality · 70%

During a cyber incident, a service provider may send logs, forensic reports, indicators, screenshots, and other evidence to a client or authorized third party. The parties may later disagree about what the sender declared, which version was sent, whether received bytes changed, or whether the receiver accepted the handover. TRUSTMESH records those exchange claims so that participants and an independent auditor can check them.

A sender creates an Evidence Capsule for exact evidence versions. TRUSTMESH measures original bytes with SHA-256 and commits a canonical manifest and Merkle proofs. The sender signs a receiver-specific, nonce-bound commitment with an organization-bound Ed25519 key. Compellio Registry anchors the Capsule and sender commitment. The receiver retrieves the files, recomputes their measurements, and signs an explicit ACCEPTED or REJECTED receipt. The receipt is registered as a distinct TAR. An exportable auditor checks the exchange bundle, files, signatures, Merkle proofs, Registry reads, and chain checks where configured. The original evidence documents are not stored in the Registry.

### Retained local live exchange · 12 December 2026

A successful run used local Docker Compose PostgreSQL, Compellio DCAP.Web v0.0.9, and local Anvil. Two temporary organizations exchanged a non-empty 175-byte synthetic PDF. The receiver recomputed the file hash and signed ACCEPTED. Capsule verification passed; the final handover state was `accepted`; the independent live auditor returned **VERIFIED**. Three separate version-1 TARs were read back at their exact versions. Each canonical payload hash matched its Registry checksum and local contract checksum.

| Exchange record | Compellio TAR ID · version | Matching Registry / chain checksum |
|---|---|---|
| Evidence Capsule | `urn:tar:eip155.31337:0x68b1d87f95878fe05b998f19b66f4baba5de1aed` · v1 | `0x45463a0a2a8bbb3d4d2423a8247fb5260e388aed424616ca0e81953e384c2d24` |
| Sender commitment | `urn:tar:eip155.31337:0xc6e7df5e7b4f2a278906862b61205850344d4e7d` · v1 | `0xc6a5a1baa4059ac55c0fbef70f2d0a8ecaaa7b8306b1a4dce3c3f1816fcc20c1` |
| Receiver receipt | `urn:tar:eip155.31337:0x59b670e9fa9d0a427751af201d676719a970857b` · v1 | `0x670d2cacf1650759628be0f9dc493d99701095b1b473c52777f11293e161a744` |

The independent verifier also detected modified bytes (**FAILED**), missing expected evidence (**INCOMPLETE**), and an unlisted file (**FAILED**). The run summary, bundle, auditor result, adversarial report, and synthetic evidence are retained in `docs/reports/live-proof-of-exchange/`. This is an executed local integration using real local services, not a mock Registry response or hosted production test. Hashes and signatures establish the recorded integrity and declarations; they do not establish factual truth, legal identity, or admissibility.

## 2. Plan to Adoption · 30%

**Users** are incident-response and SOC analysts, forensic personnel, cybersecurity service-delivery teams, client security teams, and authorized auditors. **Potential buyers** include a cybersecurity-services director, Head of SOC, CISO, CTO, or enterprise security-operations owner.

**Primary prospective account — InfoSoft Systems Kosovo.** The company publicly lists cybersecurity and security-operations services, including incident-response-related capabilities. This makes it a relevant discovery target for a provider-to-client evidence handover workflow. The published commercial route is [sales@infosoftsystems-ks.com](mailto:sales@infosoftsystems-ks.com). No customer, partner, pilot, endorsement, or agreement is claimed.

**Second prospective account — TESSA Sec Prishtina.** Its public service information describes managed SOC and incident-response-related services. Tessa Group identifies **Bujar Ibrahimi** as General Manager for Tessa Sec Prishtina; the published local contact is [info.sec.ks@tessa.group](mailto:info.sec.ks@tessa.group). This is a discovery route, not a confirmed buyer or supporter.

**End-user discovery route.** The Kosovo Banking Association’s Cyber Security Committee can help validate evidence receipt and audit needs in regulated environments. Its page, published 3 March 2025, lists Tanzer Abazi (TEB Bank) as chair and Fatmir Hasani (Ziraat Bank Kosova) as vice-chair. They and their organizations are potential discovery contacts only, not TrustMesh customers or endorsers. No outreach is represented as sent.

### Proposed six-week pilot — not agreed

| Period | Proposed work |
|---|---|
| Weeks 1–2 | Map one provider-to-client workflow, roles, governance, data handling, baseline and pilot acceptance criteria. Use synthetic evidence unless participants formally authorize real evidence. |
| Weeks 3–4 | Validate sender Capsule and commitment, Compellio read-back, receiver file checks, signed decision, and separate receipt TAR across two organizations. |
| Week 5 | Reproduce the independent audit; test modified, missing, and unexpected evidence and record results. |
| Week 6 | Review measurements and operational fit; document integration needs and decide whether to prepare a commercial proposal. |

Measure evidence preparation and review time against a baseline, inventory accuracy, signed-receipt completion, exact-version Registry read-back, modified-file detection, and independent-audit reproducibility. These are proposed measures, not achieved outcomes. An organization subscription or enterprise license with usage tiers is a pricing hypothesis; customer demand, willingness to pay, price, revenue, pilot participation, and savings have not been validated.

## 3. Product differentiation and readiness · supporting context

TRUSTMESH focuses on accountability for the **whole exchange**: sender declaration, exact Capsule version, receiver-side verification, signed acceptance or rejection, separate Registry records, and an auditor that can reproduce the checks without the application database. The React/TypeScript frontend and modular FastAPI backend retain the existing evidence and incident architecture. Relevant controls include organization-scoped authorization, Argon2id password hashing, server-side sessions, CSRF and Origin checks, append-only audit events, Ed25519 proof-of-possession, and a background registration worker.

The recorded backend suite passed **254 tests plus 10 subtests** (with two reported SQLite/Alembic expression-index reflection warnings). Migration `0008 (head)` was applied to the existing local PostgreSQL database without resetting volumes. Frontend typecheck, API-client checks, and production build passed. npm and Python lockfile audits reported zero known findings for the checked dependencies; these are dependency audits, not container image scans.

**Not verified for production:** a dedicated PostgreSQL cross-tenant isolation matrix; a current built-container CVE scan; live BCBCTI TAXII submission/read-back; production deployment and recovery; independent security, penetration, or accessibility assessment. TRUSTMESH is not claimed to be production-certified or independently audited. The current source archive contains no competition demo MP4.

### Evidence and references

Primary implementation evidence: `docs/VERIFICATION-STATUS.md`, `docs/VERIFICATION-MATRIX.md`, `docs/reports/live-proof-of-exchange/run-summary.json`, `auditor-live-result.json`, `adversarial-live-report.json`, and the retained handover bundle. Official references: [BlockJump Challenge 3](https://kutia.net/block-jump-kosovo/open-innovation-challenges/); [Compellio Registry API guide](https://kutia.net/wp-content/uploads/2026/11/BlockJump_Getting_Started_Guide_Registry_API_BCBCTI_v1.1.pdf); [InfoSoft security services](https://infosoftsystems-ks.com/sq/sherbimet-zgjidhjet/); [TESSA Security](https://tessa-sec.com/); [Tessa Group leadership](https://tessa.group/); [Kosovo Banking Association Cyber Security Committee](https://bankassoc-kos.com/professional-committees/cyber-security-committee/).
