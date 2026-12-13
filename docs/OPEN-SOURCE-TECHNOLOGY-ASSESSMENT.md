# Open-Source Technology Assessment and Integration Plan

**Assessment date:** 2026-12-08  
**Repository baseline:** `master` at `55d2980` (`Add organization signing key proof of possession`)  
**Scope:** repository baseline and upstream research were completed before implementation; the dated update below records the changes and scans performed afterward. Upstream release and license notes reflect official sources checked on the assessment date; recheck versions and security advisories before each release.

## Current release-sprint update — 2026-12-12

The initial repository/upstream assessment below is a dated engineering snapshot. The current local Compose verification is now recorded in [VERIFICATION-STATUS](VERIFICATION-STATUS.md): 254 backend tests plus 10 subtests passed; migration `0008 (head)` was applied to the existing PostgreSQL database; a complete synthetic sender-to-receiver exchange passed against local PostgreSQL, Compellio DCAP.Web v0.0.9 and Anvil; and the independent live bundle auditor returned `VERIFIED`. Separate live auditor checks caught modified, missing, and unlisted evidence. npm and both Python runtime/development lockfile audits reported zero known findings. This does not establish production readiness.

Still open: dedicated PostgreSQL tenant-isolation/trigger tests, BCBCTI TAXII submission/read-back, a current container-image vulnerability scan, independent security/accessibility reviews, production deployment, applicant/repository details and the demo video. See the current [verification matrix](VERIFICATION-MATRIX.md) for each status and its evidence boundary.

## Initial engineering assessment

The classifications used here mean: **VERIFIED** = directly exercised against the stated live target; **TESTED** = automated or manual test passed in its named environment; **IMPLEMENTED** = code/configuration exists; **PARTIAL** = some required behavior or evidence is missing; **NOT IMPLEMENTED** = no implementation found; **BLOCKED** = the needed target or execution capability was unavailable. A historical test result is not a fresh result from this assessment.

### 1. Existing architecture overview

**IMPLEMENTED / TESTED locally.** TrustMesh is a Python/FastAPI and SQLAlchemy modular monolith with a separate sequential outbox worker, Alembic migrations, private evidence storage, and a React/TypeScript/Vite SPA. PostgreSQL is the intended production database; SQLite supports local tests. Compellio is an external registry integration, not a second application database. Existing docs: [ARCHITECTURE](ARCHITECTURE.md), [DATABASE](DATABASE.md), [COMPELLIO-INTEGRATION](COMPELLIO-INTEGRATION.md).

### 2. Feature inventory

| Capability | Status | Evidence and boundary |
|---|---|---|
| Incidents, organizations, membership, role permissions, sessions, audit history | TESTED | Implemented in the modular backend; organization scoping and 404 behavior are covered by local tests. |
| Evidence upload, version hashes, private storage, file-type validation | TESTED | SHA-256 is computed over original bytes; document content and filenames are not sent to Compellio. |
| Hash-chained incident and organization events | TESTED | Tampering and ordering failures are covered locally; registry anchors are needed to detect a rewritten tail. |
| Evidence Capsules, canonical manifest, Merkle root and inclusion proofs | TESTED | Immutable versions use deterministic, domain-separated SHA-256 Merkle commitments. |
| Ed25519 organization keys, proof-of-possession, signed sender commitment and receiver receipt | TESTED | Local tests cover signatures, key binding, replay/expiry handling, receiver file checks, and state gating. |
| Compellio Registry and chain verification | LIVE VERIFIED, local full exchange | Three distinct Capsule, sender and receipt TAR records were read at exact version 1 and matched JCS/Registry/chain checksums in the final synthetic exchange; earlier v1/v2 history remains separate. |
| Handover export and independent offline/live auditor CLI | LIVE VERIFIED locally | The real `--live` auditor returned `VERIFIED` for the successful bundle; live copies with modified, missing and unlisted evidence returned `FAILED`, `INCOMPLETE` and `FAILED`. Automated fixture tests additionally cover signature, manifest, Merkle, replay and state cases. |
| Suricata EVE intake, event stream, incident linking and source-byte preservation | IMPLEMENTED / TESTED locally | Tenant-scoped sensor API, hashed one-time credentials, append-only event storage, evidence preservation, operator-led Capsule seal and checkpointed HTTPS shipper. No live Suricata process, production endpoint, PostgreSQL service or Registry target was connected. See [DEFENSIVE-OPERATIONS](DEFENSIVE-OPERATIONS.md). |
| STIX 2.1/TAXII 2.1 BCBCTI path | IMPLEMENTED / PARTIAL | `scripts/bcbcti_smoke.py` validates locally and can submit/read back from a configured service. Only offline validation has been observed here; no TAXII submission was performed. |
| PostgreSQL migrations and tenant scoping | IMPLEMENTED / PARTIAL | Existing PostgreSQL database reports `0008 (head)` after successful migration. The full live workflow exercised PostgreSQL; a dedicated tenant-isolation/trigger matrix, concurrency, downgrade, and restore tests remain open. |
| CI security scanning, generated SBOM, signed release/build provenance | PARTIAL | Source CycloneDX SBOM and scoped Trivy secret/configuration/license reports exist; current npm and Python lockfile audits returned zero findings. No current container image CVE scan, TrustMesh release signature, or build provenance is available. |

### 3. Compellio status

**LIVE VERIFIED for the local Proof of Exchange.** The 2026-12-12 run used the local Compose PostgreSQL database, pinned DCAP.Web v0.0.9 and Anvil. It transferred a non-empty 175-byte synthetic PDF between two temporary organizations, signed the sender commitment and receiver acceptance, read three exact TAR versions back, matched JCS/Registry/on-chain checksums, and passed the independent live auditor. Earlier synthetic TAR v1/v2 history remains recorded separately and is not the same exchange. None of these results claim a hosted Gateway or production environment.

### 4. Existing test status

**Current local result:** the backend suite passed **254 tests, 10 subtests and two known warnings in 310.56 seconds** on 2026-12-12. Frontend typecheck/API checks/build passed; Docker visual review uses synthetic API data. Live service evidence is separately recorded for the local Compose exchange and auditor. See [TESTING](TESTING.md), [VERIFICATION-STATUS](VERIFICATION-STATUS.md), and the [adversarial report](ADVERSARIAL-VERIFICATION-REPORT.md).

### 5. Security gaps

**PARTIAL / NOT IMPLEMENTED.** No independent audit or penetration test, MFA, antivirus/content scanning, application-level encryption at rest, signed CI/release provenance, or live container scan is evidenced. Current npm and Python lockfile audits returned zero findings, but Trivy image CVE scanning remains unavailable. Offline verification establishes consistency against supplied cryptographic claims; it cannot prove evidence truth, original capture authenticity, or the truth of claimed wall-clock metadata. A real local `--live` exchange is now recorded; hosted and production Registry behavior are not verified. Downloaded bundles and evidence remain untrusted input and require strict size/path handling.

### 6. Database and PostgreSQL status

**IMPLEMENTED / PARTIAL.** SQLAlchemy models include organization ownership and explicit scoped queries; PostgreSQL uses JSONB and PostgreSQL-specific advisory locking. The existing PostgreSQL database is at `0008 (head)` and the live handover exercised it. SQLite remains the automated behavior-test database; PostgreSQL tenant isolation, broader trigger coverage, downgrade and concurrent-write validation remain outstanding.

### 7. Repository and delivery status

The repository has no configured Git remote. The release packager excludes local `.env`, signing keys, SQLite databases, caches, virtual environments, and dependency build directories; the final dated archive and SHA-256 sidecar are recorded in `SPRINT-STATE.md`. The official report files are refreshed for this sprint, while applicant/member/contact/repository fields and the demonstration video remain owner-supplied.

### 8. Proposed implementation roadmap

1. **Done for the local challenge stack:** close the independent-verifier inventory gap in the existing bundle format and verify a complete signed local exchange. Existing fixture tests cover manifest/root substitutions, receipts, replay/idempotency and forbidden transitions; live destructive changes to committed Registry data are not attempted.
2. Generate a real CycloneDX SBOM with Syft for the source tree and, when a local image can be built, each shipped TrustMesh image. Preserve tool version, command, target and output hash.
3. Run Trivy vulnerability, misconfiguration, secret, license and container scans on those exact targets; record findings and triage, do not suppress failures without a documented reason. Obtain scanner binaries through verified, pinned release provenance.
4. Add a narrowly scoped CI/release workflow, then use Cosign to sign release artifacts and attest the SBOM. This is software-delivery integrity and remains separate from evidence transfer and Compellio anchoring.
5. Complete the still-pending PostgreSQL trigger/isolation checks and BCBCTI TAXII read-back against the actual local services.
6. Keep OpenCTI/MISP interoperability optional, and complete the official competition report/video only from observed run evidence.

### 9. Principal risks

- **Local-to-production gap:** Docker Compose, PostgreSQL migration `0008`, current local service health and a complete signed synthetic exchange were verified locally. BCBCTI submission, PostgreSQL-specific tenant-isolation tests, image CVE scan, production deployment and independent assessment remain open.
- **Supply chain:** Trivy's official advisory records a 2026 compromise of release channels. Obtain scanner binaries through independently verified immutable releases and digests; avoid floating tags/actions and `latest`.
- **Cryptographic scope:** hashes and signatures protect integrity and key attribution under stated assumptions, not factual truth, capture authenticity, or legal admissibility.
- **Tenant isolation:** application query scoping needs actual PostgreSQL tests, especially for every new export, scanner result, and cross-organization handover route.
- **Operations:** 8 GB RAM and zero-budget operation favor host/CI CLI scanners over persistent services; OpenCTI/MISP full deployments exceed the core product's need and increase maintenance burden.
- **Licensing:** do not copy MISP source or bundle MISP code until AGPL-3.0 distribution/network-use obligations and TrustMesh's future license are reviewed. This repository currently has no root LICENSE file.

### 10. Exact next action

The local signed exchange, exact read-backs and live auditor have passed and their outputs are retained. Next, complete BCBCTI TAXII read-back and the PostgreSQL-specific tenant-isolation/trigger matrix. Keep each remaining stage PARTIAL until its own output is retained. No additional registry or handover format is needed.

## Upstream technology assessment

The upstreams were checked through their official GitHub repository, README/docs, release pages and license files as available. Runtime dependencies are not proposed for the TrustMesh application unless noted. Release version examples are a dated research snapshot, not automatic upgrade recommendations.

| Project | Upstream snapshot and license | GO / NO-GO | TrustMesh target and proposed method | Dependencies, security/performance, effort, tests |
|---|---|---|---|---|
| [FiniumAI/evidence-verify](https://github.com/FiniumAI/evidence-verify) | Apache-2.0. README describes a standard-library offline verifier and pack format; no stable release pin was evident in the checked release view. | **GO: reuse design ideas only; NO-GO: vendor or replace verifier.** | Keep TrustMesh's signed handover bundle and CLI. Adopt explicit expected-versus-actual package inventory detection and honest offline/live labels. Preserve TrustMesh JCS, Ed25519 and Merkle wire format. | No runtime dependency if implemented natively. ZIP/TSA features add parsing and trust-store risks; do not copy. Low effort. Test listed, missing, modified, additional, duplicate, malformed and offline/unavailable cases. Finium explicitly limits its timestamp claims and says hashes do not establish truth/authenticity. |
| [sigstore/rekor](https://github.com/sigstore/rekor) | Apache-2.0 under Sigstore project policy. Rekor v1 is in maintenance; upstream describes Rekor v2's tile-based log and Trillian-Tessera direction. Rekor v2 client guidance requires the inclusion proof/checkpoint to travel in a bundle and removes online search/verification endpoints. | **NO-GO for TrustMesh evidence/runtime registry. GO as a Cosign release-signing dependency only where keyless policy selects it.** | Do not add a second evidence log. Compellio remains the required anchor. Rekor's inclusion/consistency proofs solve public software-supply-chain transparency, a different scope from Compellio TAR read-back. | Self-hosting adds storage, monitoring, key and upgrade costs; public service adds network/reliance dependency. No product/runtime perf effect if limited to release CI. Low effort when consumed implicitly by Cosign; no standalone TrustMesh integration test needed. Test artifact identity, signature/certificate policy, attestation and bundled transparency proof in release verification. |
| [sigstore/cosign](https://github.com/sigstore/cosign) | Apache-2.0. Official release page showed v3.1.6 (Nov 25) and v2.6.6 (Dec 3, 2026), with signed/immutable release records and security fixes. | **CONDITIONAL GO: sign software releases and OCI images; NO-GO for evidence handovers.** | Add post-build signatures and SBOM attestations for TrustMesh deliverables, after release workflow and exact trust policy are defined. Keep TrustMesh's Ed25519 handover signing unchanged. | CLI only in build/release jobs; keyless needs OIDC identity, Fulcio and transparency service, key-based needs protected signing key. Never expose private keys. No runtime impact. Medium effort. Test trusted identity/issuer/repository/workflow constraints, wrong image digest, invalid signature, missing attestation, and altered artifact. |
| [in-toto/in-toto](https://github.com/in-toto/in-toto) | Apache-2.0 in the checked source license. Upstream defines owner-signed layouts, authorized functionaries, step metadata, and material/product rules. | **NO-GO for adding runtime handover abstraction; CONDITIONAL GO for a later build-provenance pilot.** | TrustMesh already binds handover actions with signed commitment/receipt payloads and explicit states. For software builds, first use Cosign's signed SBOM attestation format; adopt a full in-toto layout only if named multi-party build steps need policy enforcement that the simpler attest workflow lacks. | Python tooling and signing/trust-root configuration; no runtime performance effect. Medium/high effort. Tests would verify authorized step identity, material/product hashes, skipped/reordered/unauthorized steps, and final product. Avoid duplicating the handover state machine. |
| [anchore/syft](https://github.com/anchore/syft) | Apache-2.0. v1.57.2 was the latest release shown (Nov 16); immutable signed release record. Generates CycloneDX/SPDX from directories, archives and container images. | **GO: release/build tooling.** | Generate CycloneDX JSON SBOM for source/dependency lockfiles and built TrustMesh container images; attest the exact artifact later with Cosign. Keep generated reports out of runtime data and the evidence capsule format. | Pinned external CLI, no application dependency. Scans add CPU/IO only when run and image scan requires available image/runtime. Low/medium effort. Validate SBOM parses, names expected projects/versions, captures Python and npm dependencies, and is tied to exact commit/image digest. |
| [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | Apache-2.0. v0.77.0 was the latest release shown (Dec 1), marked immutable. Supports vuln, config, secret, license and image scanning. Official GHSA describes the 2026 compromise of earlier distribution channels. | **GO: pinned CI/release scans, with verified tool acquisition.** | Scan source and production images; publish JSON reports with version, target digest, database timestamp and command metadata. Start report-only, then apply a documented severity gate after triage. | Pinned CLI and vulnerability DB updates require network/cache; no app runtime dependency. Secret results can expose sensitive strings, so reports must redact values and exclude `.env`, local DB, storage, `.venv`, `node_modules` and generated artifacts. Medium effort. Validate clean fixture plus seeded vuln/misconfig/secret/license fixtures; inspect container scan and report redaction. |
| [OpenCTI-Platform/opencti](https://github.com/OpenCTI-Platform/opencti) | Apache-2.0 for Community Edition; source files may separately carry Enterprise Edition license. v7.261204.1 was shown released Dec 4. Supports STIX 2.1, TAXII 2.1, GraphQL and Python client; full platform is a multi-service deployment. | **NO-GO for platform deployment; CONDITIONAL GO for a separate optional API/TAXII connector if a concrete customer use case exists.** | Existing BCBCTI/STIX/TAXII is the native integration point. Preserve it and optionally map/export specific STIX objects through an independently configured connector; do not install OpenCTI in core Compose. | Full platform adds substantial data services, secrets and operations, conflicting with 8 GB/zero-budget core. API connector adds credential handling and outbound network policy. Medium effort. Tests need STIX round-trip fidelity, deduplication, auth failure, timeouts, tenant scoping and no leakage of private evidence. Verify Community/Enterprise file headers before reuse. |
| [MISP/MISP](https://github.com/MISP/MISP) | AGPL-3.0. MISP 2.5.53 was shown Nov 23; active stable branch and signed release. API/event sharing and STIX interoperability are relevant; core is a separate full platform. | **NO-GO for source-code reuse or core deployment; CONDITIONAL GO for interoperable export/import through a separately reviewed API client.** | Preserve current BCBCTI path. Consider standards-based STIX/TAXII exchange only if users need it; do not copy MISP source. Review legal obligations before shipping a MISP connector/service or distributing a combined product. | Full server adds database/worker/queue/service costs. API client requires credentials, mappings, rate limits and data-governance policy. Low/medium effort as separate optional adapter. Test STIX fidelity, sharing/group scope, auth, duplication, tenant boundaries and deletion/retention. No source files or package code reused in this plan. |

## License and compatibility summary

| Upstream | License snapshot | Planned source reuse | Planned operational use | Compatibility notes |
|---|---|---|---|---|
| evidence-verify | Apache-2.0 | None | None | Reimplement compatible checks in existing auditor; preserve TrustMesh notices/formats. |
| Rekor | Apache-2.0 | None | Only as optional Sigstore service dependency for release keyless signing | Not a Compellio replacement; external trust root/availability dependency. |
| Cosign | Apache-2.0 | None | CLI signs software artifacts and attestations | Pin version; verify release provenance. Separate software artifact security from evidence integrity. |
| in-toto | Apache-2.0 for source; check spec/docs licenses separately | None now | Potential CI provenance later | Use only if provenance policy demonstrates value beyond simple signed attestations. |
| Syft | Apache-2.0 | None | CLI in CI/release | Record binary version and license; SBOM includes transitive dependencies, not proof of safety. |
| Trivy | Apache-2.0 | None | CLI in CI/release | Pin and verify release; scan output may contain sensitive findings. Advisory history makes acquisition controls mandatory. |
| OpenCTI | Apache-2.0 Community; designated Enterprise files under separate license | None | No platform; optional API/TAXII connection | Inspect headers for any individual file before reuse. |
| MISP | AGPL-3.0 | None | No platform in core; optional independently reviewed API integration only | Do not assume API coupling or hosted deployment avoids legal obligations; obtain a distribution-specific review. |

No upstream source code or new runtime dependency has been added as part of this assessment. TrustMesh currently has no root `LICENSE`; selecting one and recording third-party notices is an unresolved release/legal decision.

## Target architecture after the approved integrations

```mermaid
flowchart LR
  subgraph evidence[Evidence integrity and handover — existing TrustMesh path]
    A[Sender] --> B[Evidence Capsule + canonical manifest]
    B --> C[SHA-256 leaves + Merkle root + Ed25519 commitment]
    C --> D[Compellio TAR and exact-version read-back]
    D --> E[Receiver rehash + signed receipt]
    E --> F[Compellio receipt TAR + chain checksum]
    F --> G[Independent offline auditor / optional live Registry check]
  end
  subgraph operations[Defensive operations — Suricata EVE intake]
    O1[Suricata eve.json] --> O2[Standard-library HTTPS shipper + checkpoint]
    O2 --> O3[Sensor-authenticated tenant-scoped API]
    O3 --> O4[Append-only event + exact-byte SHA-256]
    O4 --> O5[Analyst links event to reporting incident]
    O5 --> O6[Preserve raw bytes as existing Evidence version]
    O6 --> O7[Operator seals existing Evidence Capsule]
    O7 --> D
  end
  subgraph release[Software supply-chain assurance — proposed build/release path]
    H[Source commit + lockfiles] --> I[Build TrustMesh artifacts/images]
    I --> J[Syft CycloneDX SBOM]
    I --> K[Trivy security reports]
    J --> L[Cosign signature / SBOM attestation]
    I --> L
    L --> M[Release consumer verifies signer policy + artifact digest]
  end
  N[Optional STIX/TAXII peers] -. future connector, only on need .-> O[Existing BCBCTI integration]
```

Rekor is not a second evidence registry in this architecture. It may be part of the Sigstore signing path for release artifacts when the chosen Cosign keyless flow needs public transparency. in-toto remains a policy option for build steps, not a parallel handover system. OpenCTI and MISP stay optional peers.

## Integration sequence and acceptance evidence

| Priority | Change | Files/surfaces likely affected | Acceptance and tests | Estimated effort |
|---|---|---|---|---|
| P0 | Close auditor expected/actual file-set gap | `scripts/verify_handover_bundle.py`; `backend/tests/integration/test_handovers.py`; auditor docs | **TESTED:** missing, altered, nested unexpected, exact and malicious-path cases; missing/altered/unexpected cannot yield a clean verification outcome. Preserve bundle schema and current signatures. | Done |
| P0 | Expand adversarial coverage map and remaining tests | `backend/tests/integration/test_handovers.py`; capsule/tenant/migration tests; test report | Exercise manifest/root substitution, invalid signatures/receipt, unauthorized receiver, replay/duplicate receipt, foreign tenant access, exact Registry version mismatch and forbidden transitions against actual handlers/verifier; report output from real test execution. | Small/medium |
| P1 | Produce source SBOM | `docs/reports/supply-chain/trustmesh.cdx.json`; Syft 1.57.2 | **TESTED:** CycloneDX 1.7, 51 package components (35 Python lock matches and 16 npm lock components), with dependency references structurally checked. Re-composed against the revised runtime lock on 2026-12-09. Built images and OS packages are not included. | Done for source locks; image SBOM remains blocked |
| P1 | Scan repository and shipped images | Trivy 0.77.0; `docs/reports/supply-chain/` | **PARTIAL / TESTED:** secret scan returned zero findings in the declared scope; config scan is clean after the Dockerfile fix; 15 npm license records were classified MIT. CVE database initialization and image scanning remain blocked. | Partial |
| P1 | Sign release artifacts and SBOM | future `.github/workflows/` release workflow; Cosign policy/docs | Verify exact artifact digest, signer identity/issuer/workflow and SBOM predicate; tampered/wrong-identity artifacts fail. No private signing key in repo. | Medium |
| P1 | Live platform/integration verification | existing Compose profile, PostgreSQL, Compellio, Anvil, BCBCTI | Preserve command output, image digests, TAR IDs/versions, exact-version checksums, migration status and TAXII result. Keep actual external writes opt-in. | PARTIAL: PostgreSQL migrations through `0007`, one signing-key trigger rejection, and synthetic TAR v1/v2 checks are verified. BCBCTI TAXII read-back, full signed cross-organization handover, PostgreSQL tenant isolation and post-restart service health evidence remain outstanding. |
| P2 | OpenCTI/MISP adapter decision | separate optional adapter module only after need | Customer use case, data map, legal assessment, tenant/credential tests and measured operations cost. | Deferred |

### Adversarial test matrix — historical pre-change coverage review

| Attack | Existing evidence found | Gap/next test |
|---|---|---|
| Evidence bytes modified / missing | Capsule and handover tests; auditor checks per-file SHA-256 and size | Add explicit missing-file auditor assertion. |
| Unexpected/additional file in evidence directory | No inventory comparison in `verify_handover_bundle.py` | Add adversarial test and make check visible in report. |
| Manifest or Merkle root substituted | Capsule/hand-over paths compare manifest digest, root, proof and Registry payload; partial test coverage found | Add direct offline auditor tamper cases for manifest substitution and root substitution. |
| Invalid sender/receiver signature or receipt | Unit and handover integration coverage exists | Ensure auditor CLI negative tests assert invalid signature cannot pass. |
| Unauthorized receiver / cross-tenant access | Receiver scoping and isolation/RBAC tests exist | Confirm bundle export, files and audit rows for both parties and unrelated third tenant. |
| Replay, duplicate acknowledgment/receipt | Challenge replay and idempotency coverage exists | Distinguish replayed signed receipt from permitted idempotent retry; test duplicate Registry TAR/receipt behavior. |
| Registry version mismatch / manipulated receipt | Client and handover tests cover mismatched anchors, receipt state and read-back behavior in part | Add auditor input substitutions and exact-version mismatch as explicit test IDs. |
| Unauthorized state transition | Incident transition state-machine tests exist; handover transitions have service guards | Add direct forbidden handover transition test if not covered by existing suite. |

## Security and operational policy for approved tooling

- Pin tool versions and verify release digest/signature/attestation before execution. Never download scanners through mutable `latest` tags or unreviewed Actions tags.
- Run scanners against one exact commit and image digest. Record commands, scanner versions, database timestamps, report SHA-256 and exit codes.
- Treat scanner output as sensitive. Do not upload raw secret values, `.env`, production data, evidence files or private keys to public CI artifacts.
- Separate findings from pass/fail: no vulnerability scan proves that a system is secure; document accepted findings, owner, rationale and expiration.
- Keep Syft/Trivy/Cosign out of the runtime image unless a deployment requirement proves otherwise. Avoid OpenCTI/MISP services in core Compose on the 8 GB development machine.
- Never change TrustMesh evidence JCS, Merkle domain separation, key algorithms, TAR format or database schema as part of these tool integrations.

## Remaining blockers and release gates

1. BCBCTI TAXII submission/read-back, signed cross-organization handover and live auditor run are not yet evidenced.
2. Trivy 0.77.0's vulnerability database could not be initialized because its cache operation requires a Windows symlink denied by this sandbox. No CVE result or clean vulnerability claim exists. Docker Engine access is also unavailable, so built TrustMesh images were not scanned.
3. There is no CI workflow yet, and no repository-hosted OIDC/workflow identity is configured for Cosign keyless TrustMesh release signing. Cosign verified the downloaded Syft, Trivy and Cosign release artifacts only.
4. Root project license and a full third-party license inventory are unresolved; MISP integration remains excluded pending legal review.
5. The supplied official DOCX template is populated, but applicant/member/contact/repository details are missing, native Word pagination/export is unverified, and no demonstration video has been recorded.

## Implementation update — 2026-12-08

After recording the research matrix and plan, the approved low-risk verifier improvement was implemented in the existing auditor; no upstream source, runtime dependency, Registry, handover schema or database format was added or changed.

- `scripts/verify_handover_bundle.py` now recursively inventories entries in the evidence-only directory, does not accept symlinks as expected evidence, reports unlisted paths, treats a missing expected file as incomplete, prevents an unlisted file from receiving a passing result, and validates manifest evidence IDs as canonical UUIDs before using them in filename lookup.
- `backend/tests/integration/test_handovers.py` and `backend/tests/core/test_handover_auditor.py` now exercise absent, exact, additional, modified and path/glob-manipulated file cases against the real auditor/verifier path.
- **TESTED:** `.venv\Scripts\python.exe -m pytest backend/tests/integration/test_handovers.py backend/tests/core/test_handover_auditor.py -k "receiver_recomputes or untrusted_manifest_id" -q` — 2 passed; one Starlette/httpx deprecation warning. The integration fixture's Registry/RPC are test doubles and are not live proof.
- **TESTED:** `.venv\Scripts\python.exe scripts/static_check.py` — checked 78 modules; no syntax, import, undefined-name, call-signature or model-column errors.
- `frontend/Dockerfile` now uses the official NGINX unprivileged image pinned to an immutable digest and explicitly runs as UID 101. The app and health-check port remain 8080. Trivy's initial DS-0002 HIGH finding is absent on the post-change scan; the image itself was not built or run here.
- **TESTED:** Syft 1.57.2 generated a CycloneDX 1.7 SBOM at [docs/reports/supply-chain/trustmesh.cdx.json](reports/supply-chain/trustmesh.cdx.json). Syft cataloged source npm dependencies and installed Python package metadata; the Python list was filtered to exact names/versions in `backend/requirements.lock` (35/35 matches after the 2026-12-09 lock update). The SBOM contains 16 npm and 35 Python package components; it was re-composed from the retained Syft catalog rather than rescanned.
- `scripts/compose_sbom.py` makes the Syft source/Python inventory merge reproducible using only Python's standard library. Its tests require exact lock matches, discard unlocked environment packages, preserve dependency references and fail on a missing/mismatched pinned package.
- **TESTED:** the focused Proof-of-Exchange integration regressions cover profile, manifest/root, signature replay, anchor-reference, pending-state, isolation and idempotency assertions; the complete backend suite passed **250 tests, 3 warnings and 10 subtests in 591.15 seconds on 2026-12-11**.
- **TESTED:** Trivy 0.77.0 secret scan reported zero matches in the documented scope; the retained JSON omits secret values and source context. Its misconfiguration scan reports zero findings after the Dockerfile update, and its license scanner reports 15 npm records, all MIT. These results are scoped and do not cover runtime images or complete Python license identification.
- **BLOCKED:** Trivy vulnerability scanning stopped before a CVE result because Windows denied a symlink operation while initializing the DB cache. No vulnerability scan is represented as clean. Docker image scanning, broader PostgreSQL trigger/tenant-isolation coverage, BCBCTI, live signed handover and TrustMesh release signing remain unverified; migration/one-trigger evidence and synthetic Compellio v1/v2 checks are recorded above.
- Release provenance: Cosign 3.1.6 verified the official signature/bundle and signed checksum for itself, Syft 1.57.2 and Trivy 0.77.0; downloaded asset hashes matched signed checksum lists. No TrustMesh artifact signature was created.
- Exact scan scope, commands, outputs, hashes and limits are recorded in [the supply-chain scan report](reports/supply-chain/SCAN-REPORT.md).

The more detailed run record is [ADVERSARIAL-VERIFICATION-REPORT.md](ADVERSARIAL-VERIFICATION-REPORT.md).

## Upstream references

- [Finium evidence pack format and security limits](https://github.com/FiniumAI/evidence-verify/blob/main/README.md) · [format specification](https://github.com/FiniumAI/evidence-verify/blob/main/PACK-FORMAT.md) · [Apache-2.0 license](https://github.com/FiniumAI/evidence-verify/blob/main/LICENSE)
- [Rekor repository and v1/v2 maintenance direction](https://github.com/sigstore/rekor) · [entry and inclusion-proof API schema](https://github.com/sigstore/rekor/blob/main/openapi.yaml) · [Rekor v2 client requirements](https://github.com/sigstore/rekor-tiles/blob/main/CLIENTS.md) · [Sigstore licensing policy](https://github.com/sigstore/community/blob/main/LICENSING.md)
- [Cosign repository and supported signing modes](https://github.com/sigstore/cosign) · [verification implementation](https://github.com/sigstore/cosign/blob/main/pkg/cosign/verify.go) · [release history](https://github.com/sigstore/cosign/releases) · [Apache-2.0 license](https://github.com/sigstore/cosign/blob/main/LICENSE)
- [in-toto layouts and verification model](https://github.com/in-toto/in-toto) · [upstream layout/step verification code and docs](https://github.com/in-toto/in-toto/tree/develop/in_toto) · [Apache-2.0 license](https://github.com/in-toto/in-toto/blob/develop/LICENSE)
- [Syft repository and supported SBOM formats](https://github.com/anchore/syft) · [release history](https://github.com/anchore/syft/releases) · [Apache-2.0 license](https://github.com/anchore/syft/blob/main/LICENSE)
- [Trivy repository](https://github.com/aquasecurity/trivy) · [scanner implementation](https://github.com/aquasecurity/trivy/blob/main/pkg/commands/artifact/run.go) · [secret scanner behavior](https://github.com/aquasecurity/trivy/blob/main/docs/guide/scanner/secret.md) · [immutable release history](https://github.com/aquasecurity/trivy/releases) · [license](https://github.com/aquasecurity/trivy/blob/main/LICENSE) · [official 2026 supply-chain incident advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
- [OpenCTI capabilities and edition split](https://github.com/OpenCTI-Platform/opencti) · [GraphQL API authentication](https://github.com/OpenCTI-Platform/opencti/blob/master/docs/docs/reference/api.md) · [TAXII feed guide](https://github.com/OpenCTI-Platform/opencti/blob/master/docs/docs/usage/import/taxii-feed.md) · [release history](https://github.com/OpenCTI-Platform/opencti/releases) · [license terms](https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE)
- [MISP capabilities and AGPL-3.0 license](https://github.com/MISP/MISP) · [REST/API documentation](https://github.com/MISP/MISP/blob/2.5/docs/API_Doc.md) · [release history](https://github.com/MISP/MISP/releases)
