# TRUSTMESH update package — 2026-12-11

This archive contains the current source tree and a fresh production frontend build.

## Changes in this update

- Added one shared, simplified mesh mark and wordmark for the authenticated sidebar and sign-in pages.
- Reworked the sign-in explanation into three readable steps and made the evidence-truth limitation explicit.
- Clarified that the keyboard launcher finds pages and workflows, and added organization switching in the account menu for narrow screens.
- Added a backend startup validation that rejects zero or negative `MAX_UPLOAD_BYTES` values.
- Preserved existing APIs, database records, signed payloads, and evidence exchange protocols.

## Checks run for this package

- Frontend TypeScript check: passed.
- Frontend API client smoke checks: passed (timeout, malformed JSON, request ID handling).
- Frontend production build: passed; 200 modules transformed, entry bundle 403.69 kB minified / 124.78 kB gzip.
- Backend focused tests: 27 passed across configuration and ASGI middleware, including the new upload-limit cases.
- The full backend suite last passed 250 tests with 10 subtests on 2026-12-11, before the small upload-limit validation was added.

## Verification still outstanding

- Current-source authenticated Playwright browser run and visual inspection of the updated brand/sign-in/mobile organization switcher.
- Rebuild and authenticated workflow check against the operator's current Docker Compose stack.
- Live two-organization signed handover and independent live Registry auditor run.
- Independent security audit, penetration test, and production readiness review.

Earlier operator-observed PostgreSQL migration/trigger checks and synthetic Compellio TAR v1/v2 checksum read-back are described in `docs/VERIFICATION-STATUS.md`. They do not establish a live signed evidence handover.
