# TRUSTMESH update package — 2026-12-12

This update continues from the supplied 2026-12-12 v3 archive. The existing evidence-exchange architecture and stored data were preserved.

## Final release sprint — backend reliability and live proof

- Fixed a PostgreSQL insertion failure during Ed25519 proof-of-possession registration. The organization-bound key identifier is a namespaced SHA-256 identifier longer than the 64-character `audit_logs.object_id` column. `AuditLog.object_id` is widened to 255 characters with Alembic revision `0008`; `EvidenceEvent.object_id` and signed protocol payloads are unchanged. SQLite append-only triggers are restored after the table batch alteration, and downgrade refuses to narrow if longer IDs are present.
- Added a regression asserting that a full key ID is written into the hash-chained audit row and the chain remains valid; migration coverage checks the new length and append-only guards.
- Added `scripts/proof_exchange_live_smoke.py`, a local-only two-organization runner. It creates new random test keys in memory, sends only public keys/signatures, transfers a nonempty synthetic PDF, waits for an exact anchor covering the Capsule seal, verifies the Capsule, signs an accepted receiver receipt, and runs the independent auditor with `--live`.
- Recorded a successful local Compose PostgreSQL + Compellio DCAP.Web v0.0.9 + Anvil run. Capsule, sender commitment and receiver receipt each have separate version-1 TARs; all Registry and blockchain checksums match. Final state is `accepted`; auditor status is `VERIFIED`.
- Ran the independent auditor against the same real bundle with modified evidence, missing evidence and an unexpected extra file. Results were `FAILED`, `INCOMPLETE` and `FAILED` respectively. Detailed inputs and outcomes are in `docs/reports/live-proof-of-exchange/adversarial-live-report.json`.
- Full backend suite: **254 passed, 10 subtests, 2 known SQLite expression-index reflection warnings**. Frontend typecheck and API-client checks passed; Docker production build transformed 200 modules; current Docker-served visual review passed one desktop/mobile test using synthetic API fixtures.
- Dependency advisories: npm audit found **0 vulnerabilities**; pip-audit found **0 known vulnerabilities** in both the runtime and development locks. A Trivy built-image CVE scan and independent penetration test were not performed.
- Applied migration `0008` on the existing local PostgreSQL database. `alembic current` reports `0008 (head)`; migration job exited 0. No volume or database reset was performed.

Live proof artifacts and checksums are retained under `docs/reports/live-proof-of-exchange/`. They contain only test organization IDs, public protocol data and a synthetic PDF; no login passwords, private keys or API secrets are included.

## Follow-up visual correction

- Replaced the shield-like centerpiece in the project-owned Overview illustration with an evidence-capsule/document motif.
- Added an original, optimized login-only server-room image with dark contrast overlays; it is not shown behind evidence tables. Image provenance and the consumed Figma AI credit are documented in `docs/ASSET-LICENSES.md`.
- Fixed narrow-screen Dashboard attention rows so headings and descriptions keep a readable width and actions sit beneath the copy.
- Centralized tone mapping for the eight existing handover states and shared it between Dashboard and handover views. Unknown values fail closed visually.
- Kept the workflow guide distinct from actual Dashboard API state and kept receiver decisions separate from acknowledgment queues.
- Extended the mobile navigation modal to make the background inert and lock scrolling; focus trap, Escape, and focus restoration are covered by the visual review.
- Added mobile layout geometry assertions and a source-scoped verification ledger.

Follow-up UI verification: frontend typecheck PASS; API-client tests PASS; production build PASS (200 modules); Playwright visual review PASS (1 test) against local preview and Docker-served frontend, with synthetic API fixtures. A separate final-sprint live Proof-of-Exchange run is recorded above and in `docs/VERIFICATION-STATUS.md`. The visual fixture itself remains UI-only evidence.

## Changes in baseline update

- Reworked the Overview introduction and primary action to explain the evidence-exchange workflow more directly.
- Replaced the previous hero treatment with original TrustMesh SVG artwork integrated into a responsive, dark hero surface.
- Simplified the shared brand mark and refreshed the favicon and TrustMesh brand SVGs for consistent use across the interface.
- Corrected oversized-request error responses so the request ID in the JSON body matches the response header.
- Updated the UI/UX review and verification notes to distinguish completed checks from synthetic fixtures and unverified live workflows.

## Verification performed

- Frontend typecheck, API-client checks, and production build passed.
- Playwright visual-review test passed using the installed Chrome browser against the rebuilt local frontend. Its API responses are synthetic fixtures; it verifies layout only.
- Docker rebuilt and recreated migration, backend, worker, and frontend services. Migration exited 0; backend and frontend reported healthy; http://localhost:8080/ returned HTTP 200.
- Focused middleware regression suite passed: 13 tests.
- Python static checker passed for 82 modules; migration/model comparison passed for 24 tables.

## Remaining limits

The live exchange was verified only against the local challenge stack. BCBCTI TAXII submission, PostgreSQL-specific tenant-isolation tests, a built-container CVE scan, production deployment validation and an independent security review remain outstanding. The browser fixture must not be presented as real workspace or Registry evidence.

See docs/VERIFICATION-STATUS.md, docs/TESTING.md, and docs/UX-QUALITY-REPORT.md for scope and evidence.
