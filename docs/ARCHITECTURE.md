# Architecture

## Overview

```
 Browser (React SPA)  ──HTTPS──►  nginx  ──►  API (FastAPI, sync, uvicorn)  ──►  PostgreSQL
                                   │              │                               ▲
                                   │              └──► private evidence storage    │
                                   └ static files                                  │
                                    Worker (python -m app.worker) ─────────────────┘
                                          └──HTTPS──►  Compellio Registry API  (create / read TAR)
 Suricata eve.json ─► optional checkpointed shipper ──HTTPS + sensor token──►  telemetry intake API
```

A **modular monolith** (ADR-1): one deployable API plus one worker process sharing the code base. The worker exists so that registry calls — slow and
failure-prone — never run inside a user request and are retried durably.

The authenticated root route opens the existing Signed handovers workspace as the primary **Proof of Exchange** workflow. Incidents, Evidence, Capsules,
the independent auditor, acknowledgments, audit history, and Registry configuration remain the supporting workflow. The telemetry intake at the bottom of the
diagram is an optional evidence connector; it does not replace the exchange protocol or add a required runtime service.

## Modules (`backend/app/modules/*`)

| Module | Responsibility | Interface (service functions) | Tables |
|---|---|---|---|
| auth | registration, login/lock-out, sessions, password reset/change, CSRF/RBAC dependencies | `register_user`, `authenticate`, `resolve_session`, `switch_organization`, `request_password_reset`… | users, sessions, password_resets |
| organizations | create / rename / exact-match lookup | `create_organization`, `update_organization`, `lookup_by_slug` | organizations |
| memberships | members, roles, invitations (token, single use, 7 days) | `change_role`, `remove_member`, `create_invitation`, `accept_invitation`… | memberships, invitations |
| incidents | incident lifecycle, visibility rules, timeline, chain verification | `create_incident`, `report_incident`, `transition_incident`, `timeline`, `verify_chain` | incidents, evidence_events |
| evidence | secure ingestion, versions, sharing, authorised download | `upload_evidence`, `share_evidence`, `open_version` | evidence, evidence_versions |
| capsules | organization-scoped drafts, immutable evidence snapshots, Merkle proofs and multi-source verification | `create_capsule`, `seal_capsule`, `get_proof`, `verify_capsule` | evidence_capsules, evidence_capsule_draft_items, evidence_capsule_versions |
| handovers | organization-bound Ed25519 sender/receiver signatures, proof-of-possession key registration, immutable Capsule transfer, receiver re-hash, Registry receipt and auditor bundle | `create_key_registration_challenge`, `prove_key_possession`, `create_handover`, `sign_handover`, `handover_package`, `prepare_receiver_receipt`, `sign_receiver_receipt`, `handover_bundle` | organization_signing_keys, organization_signing_key_challenges, evidence_handovers |
| verification | compare an uploaded copy with the record **and** the registry | `verify_document` | (writes events) |
| acknowledgments | receipt / rejection / comment as new events with cryptographic reference | `create_acknowledgment`, `list_pending`, `list_history` | acknowledgments |
| registry | durable outbox, worker logic, read-back, anchors, integration status | `enqueue_*`, `process_due`, `observe_registry`, `fetch_anchors`, `integration_status` | registry_records |
| telemetry | authenticated Suricata EVE intake, tenant-scoped event search, incident/evidence links | `authenticate_sensor`, `ingest_records`, `link_event_to_incident`, `preserve_event` | telemetry_sensors, telemetry_events, telemetry_event_incident_links, telemetry_event_evidence_links |
| audit | hash-chained event writers and verifiers | `record_audit`, `record_incident_event`, `verify_*_chain` | audit_logs, evidence_events |
| notifications | in-app notifications, e-mail (SMTP/console) | `notify`, `dispatch_pending_emails` | notification_events |
| dashboard, health | aggregate counts from real rows; liveness/readiness | | |

`app/core` holds the **framework-free core** (no FastAPI/SQLAlchemy imports) — canonical JSON, hash chain, SHA-256 streaming, file-type detection,
RBAC matrix, incident state machine, verification decision table, rate limiter, ASGI middleware, storage. It is where the security-critical logic lives
precisely so that it can be unit-tested without the framework (and was).

The optional `scripts/suricata_eve_shipper.py` reads complete records from a local EVE JSONL file and forwards them to the sensor-authenticated intake API.
TrustMesh stores original record bytes and a digest, then reuses the existing incident, Evidence, Capsule, handover and Registry modules. The shipper is
at-least-once, checkpoints only after successful responses, and stops on file identity change. Sensor mode is operator-declared; there is no remote sensor
attestation, live network capture, or automated containment. See [DEFENSIVE-OPERATIONS](DEFENSIVE-OPERATIONS.md) for setup and verification boundaries.

## Key flows

**Upload** — stream to a private temp file while hashing the original bytes (size-capped) → detect real type (magic bytes, allow-list, extension must match) →
atomic move to a random name → *in one transaction*: version row, `evidence.version_added` chain event, registry outbox row, audit entry (and a notification when the evidence is shared with the counterparty).
A failed transaction deletes the stored file. The worker later registers `{sha256, size, opaque ids, local event hash}`; **no content, file name or title**.

**Report** — `draft→reported` (reporter) and `reported→notified` (system) are two events; an incident-chain checkpoint is queued for the registry; the notified
organization is notified. Evidence shared before reporting becomes visible; private evidence stays private.

**Acknowledge** — only the notified organization. Appends `acknowledgment.<action>` (payload: comment, evidence hash, hash of the event that introduced the evidence,
`scope: receipt_only`), then — only for `acknowledged` on a `notified` incident — a separate `incident.status_changed`; then queues a chain checkpoint. Older events are never touched.

**Verify** — hash the uploaded copy → compare with the recorded hash → real read of the registry record → `decide()` (see API.md). The attempt is itself recorded on the timeline.

**Evidence Capsule** — select evidence versions from one incident → seal a canonical manifest with a deterministic, domain-separated Merkle tree → append the sealed
version and its `capsule.sealed` incident event atomically → enqueue a Compellio TAR payload and an incident-chain checkpoint. Verification recomputes the
manifest and Merkle root, re-hashes stored evidence, reads the exact TAR version, checks its complete payload checksum and on-chain checksum, then confirms the
seal event is covered by a valid Registry anchor. A queued or registered TAR alone is never reported as verified. Sealed version rows are append-only; edits
start a later draft and produce a new snapshot.

**Signed handover** — an organization administrator requests a short-lived challenge bound to the active organization, requesting user, registration operation
and public-key fingerprint. The key holder signs it locally before TrustMesh activates the key; pre-existing unproved keys remain available for historic
verification but cannot sign new transfers. Private keys stay in encrypted local PKCS#8 files and are never sent to the API. The sender signs a nonce-bearing
RFC 8785 commitment that names the receiver and exact immutable Capsule version. TrustMesh queues a
distinct `handover_commitment` TAR and only exposes the receiver stage after live Registry and chain read-backs pass. The receiver downloads each explicitly shared
file, the UI hashes and saves those exact bytes, and the API recomputes the submitted hashes against the Capsule manifest and Merkle proofs. The receiver signs
an ACCEPTED or REJECTED receipt bound to the same commitment. A separate `handover_receipt` TAR is required; only its exact read-back plus the Capsule and
sender anchors can advance the state to `accepted` or `rejected`. Registry outages keep the state pending, and invalid anchors lead to `verification_incomplete`.

**Independent auditor path** — `GET /api/handovers/{id}/bundle` exports the signed claims, canonical manifest, leaves, Merkle proofs, and Registry read-back data
for organization participants. `scripts/verify_handover_bundle.py` recomputes signatures, manifest/tree/proofs and the exact local evidence file inventory without
the TrustMesh database. Missing files are incomplete; modified or additional files fail verification. Its optional `--live` mode independently requests each
TAR and its on-chain checksum through the Compellio client. An offline bundle alone is never labeled as live Registry or blockchain verification.

**Local release verification (2026-12-12)** — The actual Compose/PostgreSQL workflow was run with two separately authenticated organizations, a nonempty synthetic PDF, fresh Ed25519 keys and the real local Compellio/Anvil services. Capsule verification, sender commitment, accepted receiver receipt and independent `--live` audit passed; all three TAR checksums matched their exact versions and chain slots. Evidence and machine-readable output are in `reports/live-proof-of-exchange/`. This confirms the local challenge environment only.

## Architecture decisions

| # | Decision | Why / consequence |
|---|---|---|
| 1 | Modular monolith, not microservices | One team, strong consistency (evidence + event + outbox in one transaction). Split later along module lines if needed. |
| 2 | Server-side sessions + HMAC CSRF token + Origin check, not JWT | Immediate revocation, nothing sensitive in the browser, simple to reason about. Needs same-site deployment (nginx proxies `/api`). |
| 3 | Transactional **outbox** for registry writes | Evidence is never lost when the registry is down; one row per subject (UNIQUE) prevents duplicate rows; claim-before-call prevents concurrent submission. |
| 4 | Duplicate policy for the registry | The registry documents no idempotency mechanism. Retrying after an *ambiguous* failure (timeout, 5xx, dropped connection) can register twice. Such rows are flagged `possible_duplicate`; an accepted-but-unreadable 2xx is **never** retried. |
| 5 | Hash chain per incident and per organization (+ registry anchors) | Detects edits, deletions and re-ordering without a blockchain on our side; anchors cover tail truncation and full rewrites. It is detection, not prevention. |
| 6 | DB triggers forbid UPDATE/DELETE on event tables | Stops accidental or casual tampering; a superuser can still bypass, hence ADR-5. |
| 7 | Synchronous SQLAlchemy and `requests` | Simplicity and fewer concurrency pitfalls; endpoints run in the thread-pool, the worker is sequential (the open-source registry accepts one write at a time). |
| 8 | No runtime "mock" registry | The specification forbids simulated success. A missing registry is shown as such; test doubles exist only in tests. |
| 9 | 404 for other organizations' objects | Existence of foreign data is never revealed (IDOR). |
| 10 | Registry URL paths and auth are configuration | They could not be confirmed from the official documentation; provenance is surfaced in the UI (`Integration` page). |
| 11 | English UI, Albanian verification labels | International positioning; the five outcome labels from the specification are shown verbatim. A full sq/en i18n layer was not built. |
| 12 | `AuditLog.object_id` allows up to 255 characters (migration `0008`); `EvidenceEvent.object_id` remains 64 | Ed25519 key IDs use a namespaced URN plus SHA-256 and exceed 64 characters. Widening the audit column fixes real PostgreSQL insertion without changing signed payloads, the incident event schema or cryptographic formats. Downgrade refuses to truncate stored identifiers. |

## Deviations from the specification (explicit)

- **Receiver-completed handover** — sender and receiver signatures, file/Merkle recomputation, distinct receipt TAR, auditor bundle and external CLI are implemented and tested with Registry/RPC doubles. A current live local Compose run also completed the two-organization flow and auditor `--live` against real Compellio/Anvil services. This is not BCBCTI submission or production evidence; see SECURITY.md and VERIFICATION-STATUS.md.
- **Receiver notifications** — incoming transfers appear in the organization's Signed handovers page; a separate email/webhook notification is not implemented.
- **Compellio webhooks / asynchronous confirmation** — not implemented (signature scheme undocumented); a record accepted with only a receipt stays `submitted`, never `registered`.
- **Prometheus metrics endpoint** — not implemented; monitoring = health endpoints, structured JSON logs, the Integration page.
- **Demo video** — cannot be produced here; the script and guide are provided.
