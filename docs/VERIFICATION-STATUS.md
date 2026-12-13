# Verification status — 2026-12-12 final release sprint

This is the authoritative status for the current source and local release run. `TESTED` means an automated check passed in the stated environment. `VERIFIED` means the actual configured service returned and passed the checks described. The results below use the local Docker Compose challenge stack; they do not establish production readiness.

## Proof of Exchange: local live run

**Result: PASS on 2026-12-12 against PostgreSQL, Compellio DCAP.Web v0.0.9 and local Anvil.** The local-only runner created two temporary organizations and users, a non-empty synthetic PDF (175 bytes), an Evidence Capsule, a sender commitment, and a receiver-signed `ACCEPTED` receipt. The receiver fetched the exact evidence bytes and recomputed the file hash. Capsule verification performed an exact-version Registry read and compared the payload checksum with the Registry checksum and the Anvil contract checksum. The independent `scripts/verify_handover_bundle.py --live` run returned `VERIFIED` after checking the bundle, signed exchange, file inventory, Registry records, chain checksums, and incident history.

The successful flow created three separate version-1 TAR records: Capsule, sender commitment, and receiver receipt. Each exact-version read-back matched its JCS payload hash, Registry checksum, and on-chain checksum. The final handover state was `accepted`. This was a real execution against local services with synthetic content, not a mock Registry response. It is not a hosted Gateway or production deployment test.

Retained evidence is in [live-proof-of-exchange](reports/live-proof-of-exchange/): the run summary, handover bundle, independent auditor result, and synthetic evidence file. The summary records exact TAR ids, checksums, manifest hash, Merkle root and run timestamp. The test runner uses generated credentials and signing keys only in memory; private keys and passwords are not included in the artifacts.

### Live negative checks

The independent verifier was also run against three copies of the evidence directory while leaving the successful originals untouched:

| Case | Expected and actual outcome | Observed result |
|---|---|---|
| Append bytes to the received file | `FAILED` | File hash mismatch detected. |
| Remove the expected evidence file | `INCOMPLETE` | Missing expected file identified. |
| Add an unlisted file | `FAILED` | Unexpected file identified. |

The adversarial report is [adversarial-live-report.json](reports/live-proof-of-exchange/adversarial-live-report.json). Signature, manifest/root substitution, replay, cross-tenant reads, premature receipt, and state-transition cases remain covered by automated tests using Registry/RPC doubles; they are not claimed as live tampering attempts against the running Registry.

## Current check results

| Area | Status | Evidence and boundary |
|---|---|---|
| Backend regressions | **TESTED** | 254 passed, 10 subtests passed, two known SQLite/Alembic expression-index reflection warnings, 310.56 seconds. |
| Signing-key audit identifier | **FIXED / TESTED** | Migration `0008` widens `audit_logs.object_id` to 255 characters so Ed25519 key ids are not truncated; SQLite append-only triggers are restored after batch migration. Regression asserts the complete key id is hash-chain audited. |
| Existing PostgreSQL database | **VERIFIED** | Migration service exited 0; `alembic current` reported `0008 (head)`. Existing volumes and records were retained. |
| Backend, worker, frontend, and local challenge services | **LIVE VERIFIED** | Compose reports backend, database and frontend healthy; worker, Registry, BCBCTI and Anvil running. Nginx configuration test passed; app root and `/api/health/live` returned HTTP 200. |
| Frontend types, API-client checks, and production bundle | **TESTED** | `npm run typecheck`, `npm run test:api`, and production Docker/Vite build passed; the build transformed 200 modules. |
| Overview visual review | **TESTED** | Playwright visual test passed on desktop and 390-pixel mobile using synthetic fixture responses against the current Docker-served frontend. It checks layout and interaction, not live tenant values or authenticated state. Screenshots: [Compose review](screenshots/review-2026-12-12-compose/). |
| Dependency audits | **TESTED, scoped** | `npm audit --audit-level=high`: zero findings. `pip-audit` against both runtime and development lockfiles: zero findings. Reports: [supply-chain](reports/supply-chain/). These are dependency audits, not image CVE scans. |
| SBOM and container vulnerability scan | **PARTIAL** | The existing source CycloneDX SBOM and prior scoped secret/config/license reports are retained. No current Trivy container-image vulnerability result is available. |
| BCBCTI TAXII submission | **IMPLEMENTED; NOT VERIFIED LIVE** | No STIX submission/read-back was performed in this sprint. |
| PostgreSQL tenant-isolation suite | **NOT VERIFIED** | Full backend tests use test fixtures/SQLite. The real PostgreSQL handover ran successfully but does not cover a dedicated cross-tenant adversarial matrix. |
| Production readiness / independent assessment | **NOT VERIFIED** | No production deployment, penetration test, independent security audit, certification, or WCAG audit is claimed. |

## Reproduce or inspect

- Full local signed exchange: `python scripts/proof_exchange_live_smoke.py` (local Compose only; creates new synthetic organizations, evidence, and three local Registry writes; inspect script safeguards before intentionally rerunning).
- Independent live verification of the retained bundle: `python scripts/verify_handover_bundle.py docs/reports/live-proof-of-exchange/handover-bundle.json --files-dir docs/reports/live-proof-of-exchange/evidence --live` when the same local Registry and Anvil state is available.
- Inspect the retained run and exact TAR checksums in `docs/reports/live-proof-of-exchange/run-summary.json` and the independent result in `auditor-live-result.json`.
- Existing service health: `docker compose --profile compellio-local ps -a`; do not run `down -v`, remove volumes, or repeat the live write smoke against existing state without reviewing its safeguards.

The accepted result establishes byte-level consistency and the recorded signed exchange in this local test. Hashes do not establish that evidence is factually true, identify a real-world key holder, or establish legal admissibility.
