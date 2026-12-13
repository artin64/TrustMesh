# TrustMesh API

Base path `/api`. JSON in, JSON out (evidence upload and verification are `multipart/form-data`). Machine-readable schema in
development: `GET /api/openapi.json` (disabled when `ENVIRONMENT=production`).

## Conventions

- **Authentication**: server-side session in an `HttpOnly` cookie (`tm_session`). `POST /api/auth/login` returns `csrf_token`; send it as
  `X-CSRF-Token` on every `POST/PATCH/PUT/DELETE`. State-changing requests that carry an `Origin` header must come from `ALLOWED_ORIGINS`.
- **Active organization**: the session has one active organization (switch with `POST /api/auth/switch-organization`). Every request
  re-validates the membership, so removing a member takes effect immediately.
- **Errors**: `{"error": {"code": "...", "message": "...", "request_id": "...", "details": [...]}}`. `404` is also returned for objects that exist
  but belong to someone else (existence is never revealed). Validation errors (`422`) never echo submitted values.
- **Pagination**: `page`, `page_size` (≤ 100) → `{"items": [...], "total", "page", "page_size"}`.
- **Identifiers** are UUIDs. Timestamps are ISO-8601 UTC.
- **Rate limiting** is per process (see SECURITY.md); `429` carries `Retry-After`.

## Endpoints

Generated from the code by `scripts/gen_api_docs.py`; access names are the permissions in the role matrix of [SECURITY.md](SECURITY.md).

<!-- BEGIN ENDPOINTS -->
| Method | Path | Required access |
|---|---|---|
| GET | `/api/acknowledgments` | `ack:read` |
| GET | `/api/acknowledgments/pending` | `ack:read` |
| GET | `/api/audit/logs` | `audit:read` |
| GET | `/api/audit/verify` | `audit:read` |
| POST | `/api/auth/change-password` | signed in (no organization needed) · rate-limited |
| POST | `/api/auth/login` | public · rate-limited |
| POST | `/api/auth/logout` | signed in (no organization needed) |
| GET | `/api/auth/me` | signed in (no organization needed) |
| POST | `/api/auth/password-reset/confirm` | public · rate-limited |
| POST | `/api/auth/password-reset/request` | public · rate-limited |
| POST | `/api/auth/register` | public · rate-limited |
| GET | `/api/auth/sessions` | signed in (no organization needed) |
| DELETE | `/api/auth/sessions/{session_id}` | signed in (no organization needed) |
| POST | `/api/auth/switch-organization` | signed in (no organization needed) |
| GET | `/api/capsules/{capsule_id}` | `evidence:read` |
| POST | `/api/capsules/{capsule_id}/draft` | `incident:write` |
| POST | `/api/capsules/{capsule_id}/items` | `incident:write` |
| DELETE | `/api/capsules/{capsule_id}/items/{evidence_version_id}` | `incident:write` |
| POST | `/api/capsules/{capsule_id}/seal` | `incident:write`, `registry:manage` |
| GET | `/api/capsules/{capsule_id}/versions/{version_number}` | `evidence:read` |
| POST | `/api/capsules/{capsule_id}/versions/{version_number}/handovers` | `handover:create`, `evidence:share`, `registry:manage` |
| GET | `/api/capsules/{capsule_id}/versions/{version_number}/proof/{evidence_version_id}` | `evidence:read` |
| POST | `/api/capsules/{capsule_id}/versions/{version_number}/verify` | `evidence:verify`, `registry:read` |
| GET | `/api/dashboard` | `incident:read` |
| GET | `/api/evidence` | `evidence:read` |
| GET | `/api/evidence/{evidence_id}` | `evidence:read` |
| POST | `/api/evidence/{evidence_id}/share` | `evidence:share` |
| GET | `/api/evidence/{evidence_id}/versions/{version_id}/download` | `evidence:download` |
| GET | `/api/handovers` | `handover:read` |
| GET | `/api/handovers/{handover_id}` | `handover:read` |
| GET | `/api/handovers/{handover_id}/bundle` | `handover:read`, `registry:read` |
| POST | `/api/handovers/{handover_id}/commitment-signature` | `handover:create`, `registry:manage` |
| GET | `/api/handovers/{handover_id}/package` | `handover:read`, `handover:receive`, `evidence:download`, `registry:read` |
| POST | `/api/handovers/{handover_id}/receipt-signature` | `handover:receive`, `registry:manage` |
| POST | `/api/handovers/{handover_id}/verification` | `handover:receive`, `registry:read` |

`GET /api/dashboard` returns organization-scoped counters. `handovers.signed_commitments` counts outgoing non-draft handovers that have passed sender signing; `handovers.awaiting_receiver` counts incoming handovers ready for the receiver step; `handovers.by_status.accepted` counts exchanges whose sender, Capsule and signed receipt anchors have passed the required exact-version checks. `recent_exchange_activity` contains only visible `handover.*` timeline events. These fields are database-derived and contain no estimated values; the older `recent_activity` field remains available for incident-wide activity.
| GET | `/api/health/live` | public |
| GET | `/api/health/ready` | public |
| GET | `/api/incidents` | `incident:read` |
| POST | `/api/incidents` | `incident:write` |
| GET | `/api/incidents/{incident_id}` | `incident:read` |
| PATCH | `/api/incidents/{incident_id}` | `incident:write` |
| POST | `/api/incidents/{incident_id}/acknowledgments` | `ack:create` |
| GET | `/api/incidents/{incident_id}/capsules` | `incident:read` |
| POST | `/api/incidents/{incident_id}/capsules` | `incident:write` |
| GET | `/api/incidents/{incident_id}/evidence` | `evidence:read` |
| POST | `/api/incidents/{incident_id}/evidence` | `evidence:upload` |
| POST | `/api/incidents/{incident_id}/report` | `incident:transition` |
| GET | `/api/incidents/{incident_id}/timeline` | `incident:read` |
| POST | `/api/incidents/{incident_id}/transition` | `incident:transition` |
| GET | `/api/incidents/{incident_id}/verify-chain` | `incident:read` |
| GET | `/api/integration/status` | `integration:read` |
| GET | `/api/invitations` | `invitation:manage` |
| POST | `/api/invitations` | `invitation:manage` |
| POST | `/api/invitations/accept` | signed in (no organization needed) · rate-limited |
| POST | `/api/invitations/decline` | signed in (no organization needed) · rate-limited |
| POST | `/api/invitations/preview` | public · rate-limited |
| DELETE | `/api/invitations/{invitation_id}` | `invitation:manage` |
| GET | `/api/members` | `member:read` |
| DELETE | `/api/members/{membership_id}` | `member:manage` |
| PATCH | `/api/members/{membership_id}` | `member:manage` |
| GET | `/api/notifications` | signed in (no organization needed) |
| POST | `/api/notifications/read-all` | signed in (no organization needed) |
| POST | `/api/notifications/{notification_id}/read` | signed in (no organization needed) |
| POST | `/api/organizations` | signed in (no organization needed) · rate-limited |
| GET | `/api/organizations/current` | any organization member |
| PATCH | `/api/organizations/current` | `org:update` |
| GET | `/api/organizations/current/signing-keys` | `member:read` |
| POST | `/api/organizations/current/signing-keys/challenges` | `member:manage` |
| POST | `/api/organizations/current/signing-keys/challenges/{challenge_id}/verify` | `member:manage` |
| POST | `/api/organizations/current/signing-keys/{key_id}/revoke` | `member:manage` |
| GET | `/api/organizations/lookup` | any organization member |
| GET | `/api/registry/records` | `registry:read` |
| POST | `/api/registry/records/{record_id}/retry` | `registry:manage` |
| GET | `/api/telemetry/events` | `telemetry:read` |
| GET | `/api/telemetry/events/{event_id}` | `telemetry:read` |
| POST | `/api/telemetry/events/{event_id}/incidents` | `telemetry:read`, `incident:write` |
| POST | `/api/telemetry/events/{event_id}/preserve` | `telemetry:read`, `evidence:upload` |
| GET | `/api/telemetry/events/{event_id}/raw` | `telemetry:read` |
| POST | `/api/telemetry/heartbeat` | sensor bearer · rate-limited |
| POST | `/api/telemetry/ingest` | sensor bearer · rate-limited |
| GET | `/api/telemetry/sensors` | `telemetry:read` |
| POST | `/api/telemetry/sensors` | `telemetry:manage` |
| POST | `/api/telemetry/sensors/{sensor_id}/revoke` | `telemetry:manage` |
| POST | `/api/telemetry/sensors/{sensor_id}/rotate-credential` | `telemetry:manage` |
| POST | `/api/verification` | `evidence:verify` |
<!-- END ENDPOINTS -->

## Key response shapes

**Organization signing-key proof of possession** — an administrator requests a challenge at `POST /api/organizations/current/signing-keys/challenges` with `{public_key, display_name}`. The response includes a canonical JSON `challenge` and its `challenge_id`; download the JSON object and sign it locally with `python scripts/handover_keys.py sign --private-file <key.pem> --payload-file <challenge.json>`. Submit only that signature to `POST /api/organizations/current/signing-keys/challenges/{challenge_id}/verify`. The challenge binds the active organization, requesting administrator, registration operation, public-key fingerprint, issue/expiry times and a random nonce. It expires after five minutes and is single-use; an invalid proof consumes it. A key is available for new handovers only after proof succeeds. Keys created before this flow remain available for historical signature verification but must be re-proved before new signing.

**Session** (`login`, `me`, `switch-organization`): `{user, csrf_token, active_organization:{id,name,slug,role}|null, memberships[], permissions[]}`.

**Incident**: `{id, reference, title, description, severity, status, side: "reporter"|"recipient", reporting_organization, notified_organization,
created_at … closed_at, can_edit, can_report, allowed_transitions[]}` (+ `stats` on `GET /incidents/{id}`).
Statuses: `draft → reported → notified → acknowledged → in_progress → resolved → closed` (`resolved → in_progress` reopens). `report` performs
`draft→reported` and `reported→notified` as two separate events.

**Evidence**: `{id, incident_id, title, visibility: "private"|"shared", is_owner, owner_organization, versions[], latest_version}`; a version has
`sha256`, `size_bytes`, `mime_type` (detected, never client-supplied) and `registry: {status, external_id, registered_at, readback_verified_at, …}`.
Registry `status`: `pending | submitting | retry_scheduled | submitted | registered | failed`. **`registered` means the registry returned a
permanent identifier; it never means verified.**

**Evidence Capsule**: create a mutable draft under an incident, add only evidence versions owned by the active organization, then seal it. A sealed version
stores an immutable manifest, `manifest_sha256`, `merkle_algorithm`, `merkle_root` and `evidence_count`. The API returns a deterministic inclusion proof for a
manifest leaf and can re-check local evidence bytes, the exact-version Registry TAR read-back, the TAR checksum on-chain and whether a Registry checkpoint
covers the seal event. The registry outbox payload contains capsule/organization IDs, an incident reference, a timestamp and cryptographic claims; it excludes
evidence content, filenames and titles.

`POST /api/capsules/{id}/versions/{version}/verify` returns `VERIFIED` only after every required check succeeds. `INTEGRITY_COMPROMISED` indicates a concrete
mismatch; `REGISTRY_UNAVAILABLE` and `VERIFICATION_INCOMPLETE` are not success and do not by themselves claim that evidence was changed. A Merkle inclusion
proof alone proves membership in the committed tree, not Registry registration or the authenticity of the original document.

**Signed cross-organization handover** — generate an encrypted Ed25519 private key on the key holder's device with `python scripts/handover_keys.py generate`, then complete the signing-key proof-of-possession flow above. Create a handover for an immutable, already anchored Capsule version and its named notified organization. The returned RFC 8785 commitment binds the sender, receiver, Capsule version, manifest, Merkle root, key id, timestamp and nonce. Sign the exact JSON payload locally with `python scripts/handover_keys.py sign --private-file <key.pem> --payload-file <payload.json>`, then submit only its `signature` value to `/api/handovers/{id}/commitment-signature`. The CLI prompts for the private-key passphrase; the API never receives private-key bytes.

The receiver first calls `GET /api/handovers/{id}/package`. The endpoint rechecks sender/Capsule Registry and chain anchors and returns the exact manifest, Merkle proofs, and protected download URLs for files explicitly shared with the receiver. This is a package-access event; it is not receipt or acceptance. The receiver downloads and re-hashes the actual bytes, then posts one result per exact `evidence_version_id` to `POST /api/handovers/{id}/verification`:

```json
{"receiver_key_id":"urn:trustmesh:key:ed25519:…","decision":"accepted","rejection_reason":"","files":[{"evidence_version_id":"…","sha256":"<64 lowercase hex>","size_bytes":1234}]}
```

Use `decision: "rejected"` plus a specific `rejection_reason` to dispute the package; a retrieval failure is reported as `error_code` instead of a hash. TrustMesh independently compares each submitted hash/size with the immutable manifest and validates its Merkle proof. It refuses acceptance if any file or proof fails, then returns an exact receipt payload bound to the same handover, Capsule, manifest, sender signature and live Registry anchors. That challenge expires after 15 minutes.

The receiver signs the returned `receipt_payload` with the same local `sign` command and submits the exact `signature` to `POST /api/handovers/{id}/receipt-signature`. A distinct receipt TAR is queued. The state becomes `receipt_pending_registry`; only after exact Capsule, sender commitment and receiver receipt payload read-backs, registered-key signatures and all available on-chain checks pass can the handover become `accepted` or `rejected`. Registry outage leaves the state pending; mismatch becomes `verification_incomplete`. A download or package-access event never advances a handover to an accepted state.

`GET /api/handovers/{id}/bundle` exports the participant-scoped manifest, item proofs, signatures, live-observed Registry payloads and checksum claims. Save it as JSON. Put downloaded items in a dedicated evidence-only directory using the UI's `<evidenceVersionId>--<filename>` naming, then run `python scripts/verify_handover_bundle.py <bundle.json> --files-dir <directory>` for offline signature/file/proof checks. The auditor checks the directory against the exact manifest file set: a missing file is `INCOMPLETE`; changed bytes are reported as a mismatch; and an additional file causes `FAILED`. An accepted handover cannot pass when its evidence bytes mismatch. Add `--live` to reread the actual Compellio TARs and on-chain checksums using this installation's `.env`; an accepted handover reports `VERIFIED` and an independently confirmed signed dispute reports `REJECTED`. Offline bundle values are exporter-supplied claims and are explicitly labeled as such by the verifier. Keys can be listed at `GET /api/organizations/current/signing-keys` and revoked at `POST /api/organizations/current/signing-keys/{key_id}/revoke`; revoked keys cannot be reactivated.

**Verification** (`POST /api/verification`, form fields `file`, `evidence_id`, optional `version_id`):
`{outcome, local_check, registry_check, registry_payload_check, blockchain_check, findings[], computed_sha256, recorded_sha256, registry_payload_sha256, registry_checksum, blockchain_checksum, tar_version, history_integrity, evidence, registry, chain, verified_at}`.

| `outcome` | UI label (sq) | Meaning |
|---|---|---|
| `INTEGRITY_CONFIRMED` | INTEGRITETI I KONFIRMUAR | uploaded document matches the local record and an exact-version Registry read-back, JCS/TAR checksum, on-chain checksum and incident history all agree |
| `INTEGRITY_COMPROMISED` | INTEGRITETI I CENUAR | a document, Registry payload/checksum, on-chain checksum or local history check disagrees; `findings` names the failed comparison |
| `EVIDENCE_NOT_FOUND` | DËSHMIA NUK U GJET | unknown, or not visible to the caller (indistinguishable) |
| `REGISTRY_UNAVAILABLE` | REGJISTRI NUK ËSHTË I DISPONUESHËM | Registry unavailable or not configured; an outage alone is never reported as tampering |
| `VERIFICATION_INCOMPLETE` | VERIFIKIMI NUK U PËRFUNDUA | required evidence is not yet available, e.g. not registered, incomplete TAR/checksum observation or an unusable Registry response |

**Acknowledgment** (`POST /api/incidents/{id}/acknowledgments`, body `{action: acknowledged|rejected|commented, comment, evidence_id?, evidence_version_id?}`):
returns `{…, scope: "receipt_only", cryptographic_reference: {evidence_sha256, referenced_event_hash, event_id, event_hash}}`.
`rejected` and `commented` require a comment. Only the notified organization may respond.

**Chain status** (`/incidents/{id}/verify-chain`, `/audit/verify`): `{ok, checked, head_seq, head_hash, error_code, error_seq}`;
with `?deep=true` the incident chain is also compared with the heads anchored in the registry (`anchors_source`, `anchors_used`).
