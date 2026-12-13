# TRUSTMESH interface design system

## Product intent

TRUSTMESH is a high-consequence evidence exchange workspace. The interface should make the next safe action obvious, expose the evidence behind a status, and distinguish real system observations from process guidance or illustration. This document describes the implementation; it is not an accessibility certification or a claim of production readiness.

## Visual foundations

- **Canvas:** deep blue-black workspace, slightly raised slate panels, fine cool borders, and a restrained lime accent reserved for primary actions and keyboard focus. Active navigation uses a muted green surface with a small status mark.
- **Typography:** sans-serif for reading; tabular numerals for counts; monospace for hashes, fingerprints, and machine identifiers. Body copy uses muted blue-gray with stronger contrast for headings and primary values.
- **Status:** status badges always include words. Green, amber, red, and blue supplement the text and are not the only signal.
- **Spacing:** compact 4/8 px rhythm with larger 16/24 px section gaps. Panels group related records and actions.
- **Responsive behavior:** the desktop shell has grouped navigation and a persistent header. On small screens navigation becomes a focus-managed drawer; dashboard summary values form a two-column grid before collapsing at larger breakpoints.
- **Motion:** the brand mark is static by default so the complete logo is visible on first paint. Decorative mesh artwork may use an explicit animation class; reduced-motion disables animation and smooth scrolling.
- **Brand:** `TrustmeshBrand` and `TrustmeshMark` provide one shared, compact mesh symbol and wordmark across the authenticated shell and sign-in screens. The mark is decorative beside the visible wordmark, so screen readers do not announce it twice.
- **Hero image:** the original generated server-room/evidence-transfer photograph fills the Overview introduction and the sign-in frame, under separate dark contrast overlays. It is never placed behind evidence or operational tables. Attribution and generator details are in `ASSET-LICENSES.md`.

## Overview dashboard

The overview opens with the actual product proposition—Proof of Exchange—plus a permission-aware action and a Compellio status card. The background photograph is decorative; status values come only from the API. Its four-value rail describes signed commitments, pending receiver decisions, accepted exchanges and active protocol steps. Accepted exchanges count only after the backend observes valid sender/Capsule/receipt anchors. A configured endpoint and a prior read-back are not represented as verification of every record.

Dashboard values are API-derived and scoped to the active organization. Exchange metrics are prioritized; incident/evidence acknowledgments stay distinct from signed exchange receipts. The exchange activity list contains visible handover events only, while the audit timeline retains the broader incident history. No sample uptime, latency, integrity percentage, test count, global organization count, or fabricated activity is presented. Registry endpoint configuration is not described as a successful read-back.

## Shared components

| Component | Use | Integrity rule |
| --- | --- | --- |
| `Layout` | Organization-aware shell, permission-filtered navigation, notifications, account menu | Navigation improves discovery; API authorization remains authoritative. |
| `WorkspaceJump` | Keyboard-accessible page and workflow launcher (`Ctrl/Cmd+K`) | Lists only routes allowed by the current role; it is not a global record search. |
| `PageHeader` / `Card` | Existing workflow screens | Keep purpose, controls, and results grouped without replacing established page flows. |
| `Badge` / `OutcomeBanner` | Status and verification results | Wording remains explicit; `Registered` is not a verification. |
| `Alert` | Actionable error, warning, or confirmation | Errors use alert semantics; non-error updates use status semantics. |
| `Hash` / `Fingerprint` | Human-friendly SHA-256 and copy affordance | Color is decorative; full hexadecimal remains the comparison value. |
| `Field`, `Input`, `Select`, `Textarea`, `Button` | Forms and actions | Labels remain associated; focus is visible; standard controls target a 44 px minimum height. |

## Status language and evidence boundaries

- **Registered** means the Registry returned a permanent identifier. It does not mean a read-back was performed.
- **Integrity confirmed** means the specific checks shown in the result passed for the compared bytes and recorded Registry data. It does not prove that evidence is factually true or establish its original author.
- **Registry unavailable** and **verification incomplete** mean a complete independent check was not made; neither means tampering.
- **Rejected** is the receiver's signed decision and is not, by itself, an integrity finding.
- **Dashboard handover tones:** `draft` is neutral; pending Registry/acknowledgment and incomplete verification are warnings; `accepted` is positive; `rejected` and `revoked` are critical. Unknown/future values fail closed in the UI instead of receiving a success color. The API remains authoritative for the actual state.
- Exporting an auditor bundle does not run the independent auditor. Offline results treat Registry values as exporter-supplied claims; live auditor mode is needed for a Registry/RPC reread.
- An illustrative SVG, process guide, configured endpoint, connected sensor, or dashboard count never substitutes for a cryptographic or operational check.

## Interaction and accessibility

- Keyboard focus uses a high-contrast `:focus-visible` outline. The workspace dialog supports `Escape` and keeps `Tab` navigation inside the modal while open.
- File selection and drag/drop remain available through labeled native controls. Inputs retain visible labels, hints, and validation feedback.
- Buttons expose disabled/loading states. Toggles announce expanded state. Results use `status`/`alert` semantics.
- Hashes and identifiers wrap on narrow screens; wide operational tables scroll inside their own frame.
- Dashboard attention rows keep the description in a full-width mobile column and put the review action below it, preserving a tappable target without pinching the copy. The mobile drawer screenshot is viewport-only; the page content behind the open modal is inert and scrolling is locked.
- Durable actions such as sealing, signing, revoking, or acknowledging keep their existing confirmation and permission checks.
- Text and status meaning do not rely on color, icons, animation, or a count alone.

## Performance and source of truth

Authenticated pages are route-lazy-loaded. Data polling remains scoped to screens that benefit from recent state. The active organization's API records and server-enforced permission matrix are authoritative; the browser only presents those results and cannot grant access or upgrade an API status into proof.
