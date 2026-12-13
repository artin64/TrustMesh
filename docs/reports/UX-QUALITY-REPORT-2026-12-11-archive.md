# TRUSTMESH UI/UX quality report

**Review date:** 2026-12-11  
**Scope:** additive dashboard, responsive and navigation refinement, truthful organization-scoped data, control readability, and local browser checks. Existing evidence, capsule, handover, acknowledgment, Registry, authorization, and audit flows remain the source of product behavior.

## Changes

| Area | Change | Status |
|---|---|---|
| Product visual system | Dark navy/slate surfaces, lime actions and focus, clearer muted text, consistent panels, higher contrast, and a shared interface vocabulary. No external font or runtime UI dependency was added. | IMPLEMENTED |
| Typography | Raised 8–10 px utility text to a minimum 11–12 px; retained larger body, control, and heading sizes. Increased the sensor revoke/rotate and capsule remove control hit areas. | IMPLEMENTED; rendered text measured in current-source browser run |
| Application shell | Grouped permission-filtered navigation, responsive mobile drawer, active-organization context, account menu, real unread notification count with loading/error states, and a keyboard workspace launcher. | IMPLEMENTED |
| Workspace launcher | Searches role-authorized workspaces only; supports `Ctrl/Cmd+K`, `Escape`, focus return and a focus loop. It does not claim global incident/evidence search. | IMPLEMENTED; keyboard open/filter/navigation and escape paths are included in the E2E regression |
| Overview | Evidence-exchange hero, decorative network-globe/server/shield SVG, recorded-state rail, process guide, actual dashboard metrics, recent incident history, handover status breakdown and Compellio status. | IMPLEMENTED; no invented uptime, latency, integrity score, global counts or security-test totals |
| Narrow-screen behavior | At widths below 360 px, the dashboard metric heading stacks to prevent a long label from pushing the card wider. Hero artwork uses the full container at 320–359 px. The application shell clips only horizontal off-canvas overflow; tables retain their own horizontal scroll containers. | IMPLEMENTED; current-source browser matrix passed without page overflow |
| Backend dashboard data | One grouped organization-scoped handover aggregate query plus Registry configuration/read-back fields. No migration or signed protocol change. | IMPLEMENTED; backend regression suite passed |
| Local dev proxy | Removed the implicit `localhost:8000` target. With no explicit `API_PROXY`, Vite returns local `503` for `/api` rather than forwarding credentials to an unknown service. | IMPLEMENTED; previous fail-closed check observed `503 api_proxy_not_configured` |
| Documentation and regression coverage | Added current responsive results, an ASVS/Top 10 security engineering assessment, and a committed E2E viewport matrix for 12 authenticated workspaces across 12 requested widths. | IMPLEMENTED |
| Shared brand and sign-in | Replaced the detailed small shield with a simpler mesh mark, shared the wordmark across the app shell and sign-in screens, and clarified the sign-in explanation of the three exchange stages. | IMPLEMENTED; current browser rendering NOT VERIFIED |
| Navigation clarity | Changed the launcher language to describe the pages and workflows it can actually find; added organization switching to the account menu for narrow screens. | IMPLEMENTED; current browser interaction NOT VERIFIED |

The 2026-12-11 frontend update was validated with TypeScript and a production build. These checks establish that the code type-checks and bundles; they do not verify how the updated mark and sign-in layout render in the running Docker image. The browser measurements below are the historical 2026-12-10 snapshot and should not be used as evidence for the new brand or mobile organization selector.

## Current-source browser results

An isolated SQLite database and synthetic accounts were used; no user records or Docker database were changed. The existing `scripts/demo_seed.py` API scenario ran against that temporary backend.

| Check | Result | Evidence and limits |
|---|---|---|
| Authenticated page render | PASS | Sign-in succeeded, `/api/auth/me` returned 200, and each of the 12 workspace routes rendered a heading. |
| Responsive route matrix | PASS | 144 measurements: 12 routes (`/overview`, `/incidents`, `/evidence`, `/capsules`, `/handovers`, `/verify`, `/acknowledgments`, `/audit`, `/integration`, `/operations`, `/members`, `/settings`) × 12 widths (320, 360, 375, 390, 414, 430, 768, 820, 1024, 1280, 1440, 1920 px). Document width stayed within viewport at every measurement. |
| Small text audit | PASS for the measured visible text set | No rendered text below 11 px in the captured route/breakpoint matrix. This is a project-specific readability floor, not a WCAG conformance claim. |
| Mobile and keyboard interactions | PASS | Mobile drawer opens/closes with an accessible state; navigation rows measure 44 px. `Ctrl+K` opens the workspace dialog; filtering, navigation and focus return work. Account menu closes with Escape; notifications report the real empty count; reduced-motion preference reduces SVG motion to `0.00001s`. |
| JavaScript page errors | PASS | No unhandled page errors were observed while navigating and measuring the 12 routes. |
| Local evidence scenario | PASS for the stated local checks | Original bytes matched the stored SHA-256; modified bytes returned `INTEGRITY_COMPROMISED`; 10 local incident history events recomputed with an intact chain. The local Registry was intentionally unconfigured, so the original result was `REGISTRY_UNAVAILABLE`. |
| Full Playwright E2E suite | Historical PASS: 10/10 on 2026-12-10 | The two-organization UI workflow reported an incident, shared a file, recorded acknowledgment, and verified original/changed bytes; the responsive test ran 432 route/viewport measurements. It used isolated SQLite, not Compellio or PostgreSQL. A 2026-12-11 current-source rerun did not complete requests to the temporary loopback harness and was interrupted without a result. Current-source E2E is NOT VERIFIED. |
| Live Compellio/Anvil | VERIFIED for synthetic TAR v1/v2 only | Operator-observed results are recorded in [VERIFICATION-STATUS.md](VERIFICATION-STATUS.md). The TAR contains no evidence-file bytes and is not a live sender-to-receiver handover. |
| Current production Docker rebuild | NOT VERIFIED in this browser audit | A local browser check of current source is not evidence that the current source was rebuilt into the running Compose images. |

The browser matrix exposed a 3 px overflow at 320 px from the illustrative hero art, then a remaining 3 px layout overflow after the art was constrained. Both were corrected. The final 144-measurement run passed. The hidden, off-canvas mobile navigation drawer can extend beyond the viewport while closed; it is clipped by the application shell and does not create document scroll.

The checks are reproducible in `frontend/e2e/responsive.spec.ts`. The committed Playwright suite passed against a temporary current-source Vite/backend harness with isolated SQLite, not against the user's running Compose images. Its suite fixture intentionally stays below the application's organization-creation rate limit; rate limiting itself remains enabled and covered by backend tests.

## Backend and security hardening in this update

- Production settings reject open self-registration.
- Production `ALLOWED_ORIGINS` and `PUBLIC_BASE_URL` must be valid HTTPS origins; credentials, wildcard hosts, paths, malformed hosts/ports and a public origin missing from the allow-list are rejected.
- Development frontend publishing binds to `127.0.0.1`; the production Compose overlay keeps its explicit 80/443 bindings.
- Regression cases cover valid production config and each rejected origin/config shape. Full current backend test run is recorded in the session test results; see [SECURITY-ENGINEERING-AUDIT.md](SECURITY-ENGINEERING-AUDIT.md) for control limitations.

## Remaining evidence before product release

- Run the committed responsive E2E test with the current Compose images and keep the output.
- Run a real two-organization evidence Capsule → signed handover → receiver decision/receipt → independent auditor `--live` flow against the live Compellio/Anvil service. The synthetic TAR v1/v2 test does not satisfy this.
- Confirm PostgreSQL immutable-trigger behavior and tenant isolation against the actual PostgreSQL runtime.
- Complete dependency vulnerability scanning after package registry access is available; the current npm advisory request was blocked by DNS, so it is not a pass.
- Commission an independent security review and test the production deployment, TLS, encrypted/off-site backups and restore. The production profile has not been deployed.

This report is not an accessibility certification, security certification, production-readiness guarantee or competition-placement guarantee.
