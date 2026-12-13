# Testing and verification

## Current source snapshot — 2026-12-12

- Backend suite — **PASS: 254 passed, 10 subtests, two known SQLite/Alembic expression-index reflection warnings, 310.56 seconds**.
- PostgreSQL schema — **LIVE VERIFIED at `0008 (head)`**; migration service exited 0 without resetting or removing volumes.
- Local Proof of Exchange — **LIVE VERIFIED** against Compose PostgreSQL, pinned Compellio DCAP.Web v0.0.9, and Anvil. Two temporary organizations exchanged a non-empty synthetic PDF; sender and receiver signatures, accepted receipt, three exact-version TAR read-backs, and the independent live auditor all passed. See [retained artifacts](reports/live-proof-of-exchange/) and [current verification status](VERIFICATION-STATUS.md).
- Live auditor negatives — **PASS** for modified, missing, and additional evidence files; original bundle artifacts remain unchanged.
- Frontend typecheck, API-client checks and production build — **PASS**; Vite transformed 200 modules.
- Playwright visual review — **PASS** on the current Docker-served frontend at desktop and 390-pixel mobile sizes. API calls were stubbed with synthetic fixtures; this verifies rendering and interactions only.
- Compose services — **LIVE VERIFIED**: database/backend/frontend healthy; worker and local Compellio services running; migration exited 0; Nginx config valid; `/` and `/api/health/live` returned HTTP 200.
- Lockfile audits — **PASS, scoped**: npm and pip-audit runtime/development lock reports contain zero known vulnerabilities. No clean Trivy image CVE scan is claimed.
- Still open: PostgreSQL-specific tenant-isolation matrix, live BCBCTI TAXII submission, container-image vulnerability scan, production deployment, independent security/accessibility reviews, and the demo video.

The visual screenshots in `docs/screenshots/review-2026-12-12-compose/` use a clearly synthetic API fixture. Do not use the fixture's workspace counts or status values as evidence of live security or Registry behavior.

## Historical test matrix — 2026-12-11 and earlier

The results below retain their original dates and scope. The 10/10 Playwright result is historical (2026-12-10); it is not current-source browser evidence. Earlier operator logs for migrations `0001`–`0007` and the synthetic TAR v1/v2 update are historical and are superseded by the final-sprint `0008` PostgreSQL revision and the separate live Proof-of-Exchange evidence above.

| Check | Result |
|---|---|
| Full backend suite | **PASS: 250 passed, 10 subtests, 3 warnings in 591.15s on 2026-12-11** with `WindowsSelectorEventLoopPolicy`. Warnings: Starlette/httpx deprecation and SQLite reflection of an expression-based index during two migration tests. Includes proof-of-possession, sender/receiver, auditor, SBOM, Suricata EVE connector, production-origin guard, and migration-0007 revocation-trigger regressions. |
| Latest backend-focused regression | **PASS: 27 passed** on 2026-12-11 for `tests/core/test_config.py` and `tests/core/test_utils_middleware.py`; includes the new rejection of zero and negative upload size limits. The full-suite result above predates this small configuration guard. |
| Proof-of-Exchange adversarial integration | **PASS:** the API/auditor regression uses Registry/RPC doubles for invalid purpose, substituted manifest/root, invalid or cross-handover replayed signatures, receipt TAR reference mismatch, pending TAR reads, missing/unlisted/changed evidence, unrelated organization reads, premature signing, and idempotent receipt-signature retry with one Registry record. |
| Suricata EVE / shipper / telemetry / migration focus | **PASS: 16 passed, 2 warnings.** Covers strict parsing, bounded nesting, file checkpoint/retry/rotation guard, `no-store` sensor credentials, tenant isolation, Evidence preservation, Capsule seal and SQLite migration. |
| Handover and migration subset | **PASS: 14 passed, 2 warnings in 57.69s.** Includes challenge/org/user binding, invalid-proof consumption, expiry/replay rejection, re-proof and usability gating for legacy keys, immutable verification timestamp, migration upgrade/downgrade, sender/receiver flow and auditor outcomes. |
| Auditor exact file-inventory and path-safety regression | **PASS**. It exercises missing, exact, additional, and modified files, plus malicious path/glob IDs; a fake Registry/RPC is used only for the integration test's live-mode branch. |
| SBOM composer lockfile/dependency-graph tests | **PASS: 2 tests** in the combined focused run; exact pins are required, unlocked installed packages are dropped, and incomplete lock matches abort generation. |
| Combined auditor + SBOM focused run | **PASS: 4 passed, 1 Starlette/httpx deprecation warning**; `.venv\Scripts\python.exe -m pytest backend\tests\core\test_compose_sbom.py backend\tests\integration\test_handovers.py backend\tests\core\test_handover_auditor.py -k "receiver_recomputes or untrusted_manifest_id or composes_only or refuses_to_publish" -q`. |
| Frontend TypeScript | **PASS after UI redesign:** `npm run typecheck` from `frontend`. |
| Frontend API client smoke tests | **PASS on 2026-12-11:** `npm run test:api` checks that server request IDs survive error normalization, stalled calls produce a bounded `request_timeout`, and malformed JSON is rejected. This is a client unit check, not an E2E or service test. |
| Frontend production bundle | **PASS on 2026-12-11:** `npm run build` from `frontend`, Vite 8.4.0; 200 modules transformed; authenticated pages are route-split lazy chunks. Latest entry bundle: 403.69 kB minified / 124.78 kB gzip. |
| Static code check | **PASS:** `python scripts/static_check.py`, 82 backend modules. |
| Migration/model consistency | **PASS locally:** `python scripts/check_migration_matches_models.py`, 24 tables; SQLite upgrade/downgrade through `0007` passes. Operator logs separately confirm the PostgreSQL migration service exited 0 and the revocation trigger blocked the tested `revoked_at` mutation. The exact Alembic revision query returned no output; PostgreSQL tenant-isolation coverage remains pending. |
| Signing-key trigger repair | **PASS locally and operator-observed on PostgreSQL:** migration `0007` repairs databases that already recorded `0006`, removes the malformed `OR OR` function shape, and prevents changing `revoked_at` after revocation. SQLite migration/regression tests pass; the operator ran the PostgreSQL script and observed the trigger reject the mutation before rollback. This is one trigger case, not full PostgreSQL security coverage. |
| Live Registry version 1 | **VERIFIED:** POST v1 returned HTTP 201. Exact-v1 and latest GETs returned v1 and the same checksum; the smoke command proceeded to PUT only after the exact-v1 Registry/JCS/on-chain checks passed. The locally recomputed JCS checksum matches Registry checksum `0xEB84BDDB0C8D537E75DDA7E1640AB40D71FD2FA0615A28FAFB4C0E7DC69BDCD8`. |
| Live Registry update v2 | **VERIFIED on pinned v0.0.9:** guarded resume returned HTTP 201 for version 2. The command verified version history and exact JCS/Registry/chain matches for v1 and v2. v1 checksum: `0xeb84bddb0c8d537e75dda7e1640ab40d71fd2fa0615a28fafb4c0e7dc69bdcd8`; v2 checksum: `0x44630768488d74b28627756e29b6ebb7a54fb9b907ce4246102941debf242a6b`. Registry image ID shown by Compose: `669f9feea1c9`. Synthetic zero-byte evidence metadata only; not an evidence transfer.
| Auditor verification | **PASS with test doubles:** valid acceptance reports `OFFLINE_PROOF_VALID` or `VERIFIED` with fake live reads; a signed dispute reports `REJECTED`; malformed profile, manifest/root, signature, receipt-anchor reference and changed copy report `FAILED`; pending TAR reads remain `PENDING`. A real `--live` Registry/chain run is not available here. |
| Compose validation | **PASS in this run:** `docker compose --profile compellio-local config --quiet`. It starts no containers. |
| Dependency audits | **PARTIAL:** `npm audit --audit-level=high` passed on 2026-12-11 with **0 vulnerabilities across the npm lockfile**. `pip-audit -r backend/requirements.lock` was attempted the same day, produced no output for more than 150 seconds, and was interrupted; it has no result. Trivy vulnerability/image scanning also remains blocked as recorded below. |
| Local browser workflow and responsive review | **TESTED:** a synthetic incident/file and Capsule v1 flow ran on FastAPI + Vite + isolated SQLite; local hash/history matched and Registry state was `REGISTRY_UNAVAILABLE`. The current-source matrix found no overflow in 144 route/viewport measurements. |
| Full frontend Playwright E2E | **Historical PASS: 10/10 on 2026-12-10** on the prior source snapshot. The current-source rerun on 2026-12-11 did not complete: browser requests to the temporary loopback harness did not finish in this execution environment; the run was interrupted without a result. Current E2E status is **NOT VERIFIED**. The prior run used isolated SQLite, not Compose, Compellio, or a signed live handover. |
| BCBCTI | **Offline validation only:** synthetic STIX 2.1 object validated; no network request or TAXII submission was made. |
| Docker, PostgreSQL, Registry, Anvil, BCBCTI runtime | **PARTIAL / OPERATOR-OBSERVED:** on 2026-12-10 the operator rebuilt backend/worker/frontend/migrate images; Compose reported DB healthy and migration exited 0. A subsequent `ps -a` showed backend, frontend and DB healthy; worker, Registry, BCBCTI, Anvil and explorer running (Registry/BCBCTI/Anvil/explorer were older containers, last started about 5 hours earlier). `Invoke-WebRequest http://localhost:8080/` returned HTTP 200. Backend logs showed `/api/health/live`, `/api/auth/me`, dashboard, handover and evidence reads returning HTTP 200. This proves local startup and basic API reachability, not a signed Compellio handover. Historical PostgreSQL logs include the malformed `OR OR` trigger SQL from 2026-12-09. Migration `0007` was added after this captured rebuild and has not yet run on the operator database. BCBCTI showed repeated startup and a heartbeat-delay warning; no TAXII submission was made. |
| Official report | **PARTIAL / TESTED:** official DOCX template populated and section/style audits passed. Its matching two-page PDF print rendition was inspected page by page. Native Word rendering/pagination is still unverified because Word reports an expired trial. |
| Syft SBOM | **TESTED:** `docs/reports/supply-chain/trustmesh.cdx.json`, CycloneDX 1.7 with 51 package components; 35 Python entries match the revised pinned runtime lock and 16 npm entries come from the frontend lock. Re-composed from the retained Syft catalog on 2026-12-09; no container image inventory is included. |
| Trivy configuration/license scan | **TESTED:** 0 misconfiguration findings after fixing the frontend container user; 15 npm license records were classified MIT. This is not a vulnerability result or complete Python license review. |
| Trivy secret scan | **TESTED:** 0 findings in the documented filesystem scope; retained report is redacted and `.env` was excluded. |
| Trivy vulnerability/container scan | **BLOCKED / NOT RUN:** database initialization failed on a sandbox-denied Windows symlink; Docker Engine access prevents image build/scan. No clean CVE result is claimed. |
| Cosign verification / TrustMesh release signature | **PARTIAL:** official Cosign, Syft and Trivy release artifacts verified with their signed bundles/checksums. TrustMesh release signing remains unimplemented; no CI OIDC identity is configured. |

## Rerun locally

From the project root:

```powershell
.\.venv\Scripts\python.exe -m compileall -q backend scripts
.\.venv\Scripts\python.exe scripts/static_check.py
.\.venv\Scripts\python.exe scripts/check_migration_matches_models.py
.\.venv\Scripts\python.exe -m pytest backend\tests -o addopts='' -q
docker compose --profile compellio-local config --quiet
docker compose --profile compellio-local up -d --build migrate backend worker frontend
Get-Content -Raw .\scripts\verify_postgres_signing_key_revocation.sql | docker compose --profile compellio-local exec -T db sh -lc 'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

The SQL regression uses a uniquely named synthetic signing-key row inside a transaction and rolls it back. It prints `PASS` only when PostgreSQL rejects an attempted `revoked_at` rewrite. Do not use `down -v` or delete the database volume.

From `frontend`:

```powershell
npm run typecheck
npm run build
npm audit
```

The historical 10/10 Playwright run on 2026-12-10 used temporary FastAPI + Vite servers and isolated SQLite; it did not use Compose or Compellio. The current Playwright config defaults to the disposable same-origin harness, which serves the built frontend and API with temporary SQLite and storage. Build first with `npm run build`, install Playwright's Chromium if needed, then run `npm run test:e2e`. An installed Chrome can be selected with `$env:E2E_CHROME_EXECUTABLE='C:\Program Files\Google\Chrome\Application\chrome.exe'`. To target a separately prepared disposable Compose test stack, set `$env:E2E_EXTERNAL_STACK='true'` and use `http://localhost:8080`; do not point E2E at an operator database with valuable data. The 2026-12-11 rerun in this execution environment could not complete loopback browser requests and has no result. Keep harness, Compose, and live Registry evidence separate; see [UX-QUALITY-REPORT.md](UX-QUALITY-REPORT.md).

The local Proof-of-Exchange smoke runner creates new local organizations and performs three Registry writes. Its successful result is already retained; inspect its safeguards and the recorded artifacts before running it again. It is not a repeatable read-only health check. The BCBCTI submission and PostgreSQL tenant-isolation matrix are separate outstanding checks. For the current stack's health only, use:

```powershell
docker compose --profile compellio-local ps -a
docker compose --profile compellio-local logs --tail=100 migrate backend worker registry-api
```

Do not use `docker compose down -v`, prune volumes, or recreate `ethereum` as part of further checks. Redact credentials in logs.

For an offline audit of an exported handover bundle, download each received file from Signed handovers and keep the UI-provided
`<evidenceVersionId>--<filename>` name:

```powershell
python scripts/verify_handover_bundle.py <bundle.json> --files-dir <evidence-directory>
```

Add `--live` only when `.env` points to a healthy intended Registry and its chain RPC. That mode creates read-only Registry/chain requests but requires network access
and valid local configuration. `OFFLINE_PROOF_VALID` confirms the local signatures/files/proofs against the export; only `VERIFIED` includes independent live reads.

To validate the synthetic BCBCTI example without submitting it, run `python scripts/bcbcti_smoke.py docs/examples/stix-indicator.json` from the root. Use `--confirm`
only when the real local service is healthy and creating a Registry record is intended.

## Status labels

- **IMPLEMENTED** means code is present.
- **TESTED** means the stated automated check passed in the described environment.
- **VERIFIED** means the actual target service behavior was observed.
- **BLOCKED / NOT RUN** means evidence is unavailable; it is not success.

See [VERIFICATION-STATUS.md](VERIFICATION-STATUS.md) for the current line between local automated tests and live service evidence.
