# Database

PostgreSQL 16 is the production target; SQLite is used for automated backend tests. Schema is managed by Alembic migrations `0001` through `0008`: `0003` adds organization signing keys and immutable handover commitments, `0004` adds receiver receipt fields and the receipt-pending state, `0005` adds one-use registration challenges and key proof timestamps, `0006` adds tenant-bound telemetry records and append-only guards, `0007` repairs the signing-key revocation guard, and `0008` widens `audit_logs.object_id` to 255 characters so complete Ed25519 key identifiers fit.

The models (`backend/app/models.py`) and migrations are cross-checked by `scripts/check_migration_matches_models.py`. The final local migration ran against the existing Compose PostgreSQL database without resetting volumes; `alembic current` returned `0008 (head)`. A regression confirms the full signing-key identifier is recorded in the hash-chained audit log and SQLite append-only guards remain installed after migration. The complete live handover exercised PostgreSQL, but a dedicated PostgreSQL cross-tenant isolation matrix and broader trigger matrix remain outstanding.

## Design rules

- **Organization ownership.** Every business row is reachable only through an organization id (`incidents.reporting_organization_id` /
  `notified_organization_id`, `evidence.owner_organization_id`, `registry_records.organization_id`, …). The service layer filters on it for every query.
- **Relationships.** `organizations 1—N memberships N—1 users`; `incidents N—1 organizations (reporter) / (notified)`; `incidents 1—N evidence 1—N evidence_versions`;
  `incidents 1—N evidence_capsules 1—N evidence_capsule_versions`; `evidence_capsules 1—N evidence_capsule_draft_items → evidence_versions`;
  `evidence_handovers` link a signed Capsule version and sender/receiver organizations to their organization-bound signing keys;
  `organization_signing_key_challenges` bind a short-lived Ed25519 possession proof to one organization, administrator and public-key fingerprint;
  `incidents 1—N evidence_events` (hash chain); `acknowledgments → evidence_events` (each acknowledgment owns the event that recorded it);
  `registry_records` point at an evidence version or a chain checkpoint through `(subject_type, subject_id)`; `audit_logs` are chained per organization.
- **Statuses** are `VARCHAR` with `CHECK` constraints (no native enums, simpler migrations). Incident statuses: `draft, reported, notified, acknowledged,
  in_progress, resolved, closed`. Registry statuses: `pending, submitting, retry_scheduled, submitted, registered, failed`. Handover statuses are `draft`,
  `pending_registry`, `pending_acknowledgment`, `receipt_pending_registry`, `accepted`, `rejected`, `verification_incomplete` and `revoked`; only exact sender,
  Capsule and signed receipt read-backs can reach the terminal `accepted` or `rejected` states.
- **Append-only tables:** `evidence_events`, `audit_logs`, `acknowledgments`, `evidence_versions`, and sealed `evidence_capsule_versions`. PostgreSQL triggers (migrations 0001–0002) raise on UPDATE, DELETE
  and TRUNCATE; the SQLite equivalents are installed by `create_all`. A superuser can disable triggers, which is why the event tables are also hash-chained.
- **Timestamps** are timezone-aware UTC (`UTCDateTime` type); event timestamps keep microseconds because they are part of the hash.
- **Secrets are never stored in the clear:** sessions, invitations and reset tokens are stored as SHA-256 hashes; passwords as Argon2id hashes.

## Hash chain layout

Each row of `evidence_events` / `audit_logs` carries `chain_key`, `seq`, `prev_hash`, `event_hash`:

```
event_hash = SHA-256( canonical_json({ v, id, chain, seq, type, actor, org, obj_type, obj_id, payload, ts, prev }) )
```

`seq` starts at 1 and `prev_hash` of the first event is 64 zeros. `UNIQUE(chain_key, seq)` makes a fork impossible; PostgreSQL appends additionally take
`pg_advisory_xact_lock` per chain. Chains: `incident:<uuid>` (timeline), `org:<uuid>` (audit log of an organization), `system` (events with no organization).
Event payloads contain identifiers, hashes and decisions only: never document content, file names or titles.

## Evidence Capsule snapshots

`evidence_capsules` holds organization-scoped draft metadata and status. `evidence_capsule_draft_items` is the mutable membership list for the current draft;
sealing copies its eligible evidence-version metadata into `evidence_capsule_versions.manifest_json`, computes both the manifest SHA-256 and a deterministic Merkle
root, and clears the draft list in the same transaction. Capsule-version rows are append-only. Starting a later draft rehydrates the prior membership but does
not edit or delete an older snapshot.

Merkle algorithm `trustmesh-merkle-sha256-v1` sorts leaves by their case-sensitive evidence-version UUID. A leaf hash is `SHA-256(0x00 || JCS(leaf))`;
an internal node is `SHA-256(0x01 || left || right)`. An unmatched node at a level is promoted unchanged; empty capsules cannot be sealed. The manifest and
Merkle commitments are revalidated before inclusion proofs or a new draft are derived from a sealed version.

## Tables

<!-- BEGIN TABLES -->
### `organizations`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `name` | str |  |
| `slug` | str |  |
| `status` | str |  |
| `created_by_user_id` | uuid.UUID | FK → users.id, nullable |
| `created_at` | datetime |  |

Constraints and indexes: UniqueConstraint `uq_organizations_slug`; CheckConstraint `ck_organizations_status`.

### `users`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `email` | str |  |
| `full_name` | str |  |
| `password_hash` | str |  |
| `is_active` | bool |  |
| `failed_login_count` | int |  |
| `locked_until` | datetime | nullable |
| `last_login_at` | datetime | nullable |
| `email_verified_at` | datetime | nullable |
| `password_changed_at` | datetime |  |
| `created_at` | datetime |  |

Constraints and indexes: UniqueConstraint `uq_users_email`.

### `memberships`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `organization_id` | uuid.UUID | FK → organizations.id |
| `user_id` | uuid.UUID | FK → users.id |
| `role` | str |  |
| `status` | str |  |
| `invited_by_user_id` | uuid.UUID | FK → users.id, nullable |
| `created_at` | datetime |  |

Constraints and indexes: UniqueConstraint `uq_memberships_org_user`; Index `ix_memberships_user_status`; CheckConstraint `ck_memberships_role`; CheckConstraint `ck_memberships_status`.

### `invitations`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `organization_id` | uuid.UUID | FK → organizations.id |
| `email` | str |  |
| `role` | str |  |
| `token_hash` | str |  |
| `status` | str |  |
| `invited_by_user_id` | uuid.UUID | FK → users.id |
| `created_at` | datetime |  |
| `expires_at` | datetime |  |
| `responded_at` | datetime | nullable |
| `accepted_by_user_id` | uuid.UUID | FK → users.id, nullable |

Constraints and indexes: UniqueConstraint `uq_invitations_token_hash`; Index `ix_invitations_org_status`; CheckConstraint `ck_invitations_role`; CheckConstraint `ck_invitations_status`.

### `sessions`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `user_id` | uuid.UUID | FK → users.id |
| `token_hash` | str |  |
| `active_organization_id` | uuid.UUID | FK → organizations.id, nullable |
| `created_at` | datetime |  |
| `last_seen_at` | datetime |  |
| `expires_at` | datetime |  |
| `revoked_at` | datetime | nullable |
| `ip` | str | nullable |
| `user_agent` | str | nullable |

Constraints and indexes: UniqueConstraint `uq_sessions_token_hash`; Index `ix_sessions_user`.

### `password_resets`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `user_id` | uuid.UUID | FK → users.id |
| `token_hash` | str |  |
| `created_at` | datetime |  |
| `expires_at` | datetime |  |
| `used_at` | datetime | nullable |

Constraints and indexes: UniqueConstraint `uq_password_resets_token_hash`; Index `ix_password_resets_user`.

### `incidents`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `reference` | str |  |
| `title` | str |  |
| `description` | str |  |
| `severity` | str |  |
| `status` | str |  |
| `reporting_organization_id` | uuid.UUID | FK → organizations.id |
| `notified_organization_id` | uuid.UUID | FK → organizations.id, nullable |
| `created_by_user_id` | uuid.UUID | FK → users.id |
| `created_at` | datetime |  |
| `updated_at` | datetime |  |
| `reported_at` | datetime | nullable |
| `notified_at` | datetime | nullable |
| `acknowledged_at` | datetime | nullable |
| `resolved_at` | datetime | nullable |
| `closed_at` | datetime | nullable |

Constraints and indexes: UniqueConstraint `uq_incidents_reference`; Index `ix_incidents_reporter_status`; Index `ix_incidents_notified_status`; CheckConstraint `ck_incidents_status`; CheckConstraint `ck_incidents_severity`; CheckConstraint `ck_incidents_distinct_orgs`.

### `evidence`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `incident_id` | uuid.UUID | FK → incidents.id |
| `owner_organization_id` | uuid.UUID | FK → organizations.id |
| `title` | str |  |
| `description` | str |  |
| `visibility` | str |  |
| `created_by_user_id` | uuid.UUID | FK → users.id |
| `created_at` | datetime |  |

Constraints and indexes: Index `ix_evidence_incident`; Index `ix_evidence_owner`; CheckConstraint `ck_evidence_visibility`.

### `evidence_versions`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `evidence_id` | uuid.UUID | FK → evidence.id |
| `version_number` | int |  |
| `original_filename` | str |  |
| `storage_key` | str |  |
| `size_bytes` | int |  |
| `sha256` | str |  |
| `detected_kind` | str |  |
| `mime_type` | str |  |
| `uploaded_by_user_id` | uuid.UUID | FK → users.id |
| `created_at` | datetime |  |

Constraints and indexes: UniqueConstraint `uq_evidence_versions_number`; UniqueConstraint `uq_evidence_versions_storage_key`; Index `ix_evidence_versions_sha256`.

### `evidence_capsules`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `incident_id` | uuid.UUID | FK → incidents.id |
| `organization_id` | uuid.UUID | FK → organizations.id |
| `title` | str |  |
| `description` | str |  |
| `status` | str |  |
| `created_by_user_id` | uuid.UUID | FK → users.id |
| `created_at` | datetime |  |
| `updated_at` | datetime |  |

Constraints and indexes: Index `ix_evidence_capsules_incident_org`; CheckConstraint `ck_evidence_capsules_status`.

### `evidence_capsule_draft_items`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `capsule_id` | uuid.UUID | FK → evidence_capsules.id |
| `evidence_version_id` | uuid.UUID | FK → evidence_versions.id |
| `added_by_user_id` | uuid.UUID | FK → users.id |
| `created_at` | datetime |  |

Constraints and indexes: UniqueConstraint `uq_capsule_draft_item_version`; Index `ix_capsule_draft_items_capsule`.

### `evidence_capsule_versions`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `capsule_id` | uuid.UUID | FK → evidence_capsules.id |
| `version_number` | int |  |
| `merkle_algorithm` | str |  |
| `merkle_root` | str |  |
| `manifest_sha256` | str |  |
| `manifest_json` | Any |  |
| `evidence_count` | int |  |
| `created_by_user_id` | uuid.UUID | FK → users.id |
| `sealed_at` | datetime |  |

Constraints and indexes: UniqueConstraint `uq_evidence_capsule_version_number`; Index `ix_evidence_capsule_versions_capsule`; CheckConstraint `ck_evidence_capsule_version_positive`; CheckConstraint `ck_evidence_capsule_version_nonempty`; CheckConstraint `ck_evidence_capsule_merkle_algorithm`.

### `organization_signing_keys`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `organization_id` | uuid.UUID | FK → organizations.id |
| `key_id` | str |  |
| `algorithm` | str |  |
| `public_key` | str |  |
| `display_name` | str |  |
| `status` | str |  |
| `registered_by_user_id` | uuid.UUID | FK → users.id |
| `created_at` | datetime |  |
| `revoked_at` | datetime | nullable |

Constraints and indexes: UniqueConstraint `uq_organization_signing_key_id`; Index `ix_org_signing_keys_org_status`; CheckConstraint `ck_org_signing_key_algorithm`; CheckConstraint `ck_org_signing_key_status`.

### `evidence_handovers`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `incident_id` | uuid.UUID | FK → incidents.id |
| `capsule_id` | uuid.UUID | FK → evidence_capsules.id |
| `capsule_version_id` | uuid.UUID | FK → evidence_capsule_versions.id |
| `sender_organization_id` | uuid.UUID | FK → organizations.id |
| `receiver_organization_id` | uuid.UUID | FK → organizations.id |
| `sender_key_id` | str | FK → organization_signing_keys.key_id |
| `status` | str |  |
| `commitment_nonce` | str |  |
| `idempotency_key` | uuid.UUID |  |
| `commitment_payload` | Any |  |
| `sender_signature` | str | nullable |
| `created_by_user_id` | uuid.UUID | FK → users.id |
| `created_at` | datetime |  |
| `signed_at` | datetime | nullable |
| `receiver_key_id` | str | FK → organization_signing_keys.key_id, nullable until a receipt challenge is prepared |
| `receiver_verification_summary` | Any | nullable, binds received-file hashes/sizes and proof outcomes |
| `receiver_receipt_payload` | Any | nullable, exact RFC 8785 receiver receipt challenge |
| `receiver_signature` | str | nullable; freezes signed receipt material |
| `receiver_receipt_created_at` | datetime | nullable; challenge expires 15 minutes after creation |
| `receiver_signed_at` | datetime | nullable |

Constraints and indexes: UniqueConstraint `uq_evidence_handover_nonce`; UniqueConstraint `uq_handover_sender_idempotency`; Index `ix_handovers_sender_status`; Index `ix_handovers_receiver_status`; Index `ix_handovers_capsule_version`; CheckConstraint `ck_handover_distinct_orgs`; CheckConstraint `ck_evidence_handover_status`.

### `evidence_events`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `incident_id` | uuid.UUID | FK → incidents.id |
| `actor_user_id` | uuid.UUID | FK → users.id, nullable |
| `organization_id` | uuid.UUID | FK → organizations.id, nullable |
| `chain_key` | str |  |
| `seq` | int |  |
| `event_type` | str |  |
| `object_type` | str |  |
| `object_id` | str | nullable |
| `payload` | Any |  |
| `created_at` | datetime |  |
| `prev_hash` | str |  |
| `event_hash` | str |  |

Constraints and indexes: UniqueConstraint `uq_evidence_events_chain_seq`; UniqueConstraint `uq_evidence_events_hash`; Index `ix_evidence_events_incident_seq`.

### `audit_logs`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `actor_user_id` | uuid.UUID | FK → users.id, nullable |
| `organization_id` | uuid.UUID | FK → organizations.id, nullable |
| `chain_key` | str |  |
| `seq` | int |  |
| `event_type` | str |  |
| `object_type` | str |  |
| `object_id` | str | nullable |
| `payload` | Any |  |
| `created_at` | datetime |  |
| `prev_hash` | str |  |
| `event_hash` | str |  |

Constraints and indexes: UniqueConstraint `uq_audit_logs_chain_seq`; UniqueConstraint `uq_audit_logs_hash`; Index `ix_audit_logs_org_seq`.

### `acknowledgments`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `incident_id` | uuid.UUID | FK → incidents.id |
| `evidence_id` | uuid.UUID | FK → evidence.id, nullable |
| `evidence_version_id` | uuid.UUID | FK → evidence_versions.id, nullable |
| `organization_id` | uuid.UUID | FK → organizations.id |
| `user_id` | uuid.UUID | FK → users.id |
| `action` | str |  |
| `comment` | str |  |
| `evidence_sha256` | str | nullable |
| `referenced_event_hash` | str | nullable |
| `event_id` | uuid.UUID | FK → evidence_events.id |
| `created_at` | datetime |  |

Constraints and indexes: Index `ix_acknowledgments_incident`; Index `ix_acknowledgments_org`; CheckConstraint `ck_acknowledgments_action`.

### `registry_records`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `organization_id` | uuid.UUID | FK → organizations.id |
| `incident_id` | uuid.UUID | FK → incidents.id, nullable |
| `subject_type` | str |  |
| `subject_id` | uuid.UUID |  |
| `payload` | Any |  |
| `payload_sha256` | str |  |
| `status` | str |  |
| `attempts` | int |  |
| `ambiguous_attempts` | int |  |
| `next_attempt_at` | datetime |  |
| `last_attempt_at` | datetime | nullable |
| `last_error_code` | str | nullable |
| `last_error_message` | str | nullable |
| `external_id` | str | nullable |
| `external_receipt` | str | nullable |
| `external_checksum` | str | nullable |
| `external_version` | int | nullable |
| `registry_endpoint` | str | nullable |
| `response` | Any | nullable |
| `registered_at` | datetime | nullable |
| `readback_verified_at` | datetime | nullable |
| `created_at` | datetime |  |
| `updated_at` | datetime |  |

Constraints and indexes: UniqueConstraint `uq_registry_records_subject`; Index `ix_registry_records_due`; Index `ix_registry_records_incident`; Index `ix_registry_records_external`; CheckConstraint `ck_registry_records_status`; CheckConstraint `ck_registry_records_subject`.

### `notification_events`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid.UUID | PK |
| `recipient_user_id` | uuid.UUID | FK → users.id |
| `organization_id` | uuid.UUID | FK → organizations.id, nullable |
| `kind` | str |  |
| `title` | str |  |
| `body` | str |  |
| `object_type` | str | nullable |
| `object_id` | str | nullable |
| `created_at` | datetime |  |
| `read_at` | datetime | nullable |
| `email_status` | str |  |
| `email_error` | str | nullable |

Constraints and indexes: Index `ix_notifications_recipient`; CheckConstraint `ck_notifications_email_status`.

<!-- END TABLES -->
