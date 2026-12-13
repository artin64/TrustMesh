# Verification matrix — final release sprint, 2026-12-12

`TESTED` records a passed automated check. `LIVE VERIFIED` records a check against the named running service. Synthetic data is identified explicitly. Detailed evidence and limitations are in [VERIFICATION-STATUS.md](VERIFICATION-STATUS.md).

| Claim | Status | Evidence | Scope and limitation |
|---|---|---|---|
| Full backend regression suite passes. | **TESTED** | 254 passed, 10 subtests passed, two SQLite/Alembic expression-index reflection warnings; 310.56 seconds. | Backend suite uses automated fixtures/SQLite and Registry/RPC doubles where applicable. |
| Audit log retains the complete Ed25519 signing-key identifier. | **TESTED** | Regression asserts full key id is recorded and audit hash chain verifies; migration regression checks width and SQLite append-only triggers. | Specific regression for the audit object-id length defect. |
| Existing PostgreSQL data migrated without volume reset. | **LIVE VERIFIED** | Compose migration exited 0; `alembic current` returned `0008 (head)`. | Local PostgreSQL only; tenant-isolation matrix and load/restore behavior are not established. |
| Two-organization exchange reached a signed accepted state. | **LIVE VERIFIED** | Real local API and PostgreSQL; sender commitment, exact evidence download/hash, receiver Ed25519 `ACCEPTED` receipt, and final handover status `accepted`. | Synthetic 175-byte PDF; local challenge stack, not hosted or production. See retained bundle and summary. |
| Capsule exact-version read-back matches Registry and blockchain. | **LIVE VERIFIED** | Capsule verification invoked the actual endpoint; exact TAR payload/JCS, Registry checksum, and Anvil checksum matched. | Local Compellio DCAP.Web v0.0.9 and disposable Anvil chain. |
| Sender and receiver records have separate Registry anchors. | **LIVE VERIFIED** | Sender commitment TAR and receiver receipt TAR each written, read back at exact version 1, and matched to Registry and chain checksums. | Local Registry/Anvil only. Exact IDs/checksums are retained in `docs/reports/live-proof-of-exchange/run-summary.json`. |
| Independent auditor reproduces the live accepted result. | **LIVE VERIFIED** | `verify_handover_bundle.py --live` returned `VERIFIED` on the exported handover bundle with original evidence bytes. | Requires the same local Registry and chain state. Does not rely on the TrustMesh DB for offline signature/file checks; live check uses read-only external reads. |
| Modified evidence copy is detected. | **LIVE VERIFIED** | Appended bytes to a copy; auditor returned `FAILED` for file hash mismatch. | Real auditor against retained bundle; original artifact was not changed. |
| Missing expected evidence is detected. | **LIVE VERIFIED** | Empty evidence directory; auditor returned `INCOMPLETE` and listed missing item. | Real auditor against retained bundle. |
| Additional unlisted evidence is detected. | **LIVE VERIFIED** | Added `unlisted/unexpected.txt`; auditor returned `FAILED` and identified the unexpected file. | Real auditor against retained bundle. |
| Manifest/root substitution, invalid signatures, replay, tenant scoping, and transition guards are rejected. | **TESTED** | Existing API/auditor integration regressions passed in the 254-test suite. | Registry/RPC use test doubles; no live attempt to tamper with signed production data. |
| Runtime services and health routes respond. | **LIVE VERIFIED** | Local Compose DB/backend/frontend healthy; worker, Registry, BCBCTI and Anvil running; `nginx -t` passed; `/` and `/api/health/live` returned HTTP 200. | Local Docker Desktop stack only. |
| Current frontend visual hierarchy and mobile navigation render. | **TESTED** | Playwright test passed on the current Docker-served page; desktop and 390×844 mobile. | API routes were intercepted and returned synthetic fixtures; this is visual/navigation verification, not authenticated live data. |
| Frontend typecheck, API-client checks, and production build pass. | **TESTED** | `npm run typecheck`, `npm run test:api`, and Vite production build passed; 200 modules transformed. | Does not replace authenticated browser E2E or service-level workflow checks. |
| Dependency advisories in lockfiles. | **TESTED, scoped** | `npm audit --audit-level=high` and `pip-audit` for runtime and development lockfiles returned zero known vulnerabilities. | Point-in-time dependency checks; not a container-image scan or independent security audit. |
| SBOM present and current source packages represented. | **PARTIAL** | CycloneDX source SBOM retained in `docs/reports/supply-chain/`. | Not a scan of the running image; see its report for scope. |
| BCBCTI TAXII submission and exact Registry read-back. | **NOT VERIFIED** | No submission was run during this sprint. | Offline STIX validation or implemented code must not be represented as a live TAXII exchange. |
| PostgreSQL cross-tenant adversarial matrix. | **NOT VERIFIED** | No dedicated live PostgreSQL tenant-isolation run was made. | Automated backend isolation tests are not equivalent to a PostgreSQL-specific matrix. |
| Trivy image CVE scan, independent penetration test, and production readiness. | **NOT VERIFIED** | No clean current image vulnerability scan, independent assessment, or production deployment evidence. | Keep these as open release gates for deployment beyond the local competition stack. |
| Competition demo video and adoption evidence. | **NOT RECORDED / NOT PROVIDED** | No video, applicant/contact details, repository URL, customer interviews, pilot or commercial outcome is included. | Applicant must provide these externally; do not invent them. |

## Evidence artifacts

- `docs/reports/live-proof-of-exchange/run-summary.json`
- `docs/reports/live-proof-of-exchange/handover-bundle.json`
- `docs/reports/live-proof-of-exchange/auditor-live-result.json`
- `docs/reports/live-proof-of-exchange/adversarial-live-report.json`
- `docs/reports/supply-chain/pip-audit-runtime.json`
- `docs/reports/supply-chain/pip-audit-development.json`
- `docs/screenshots/review-2026-12-12-compose/` (synthetic UI fixture screenshots)
