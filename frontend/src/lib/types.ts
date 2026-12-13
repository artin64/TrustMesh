export type IncidentStatus = "draft" | "reported" | "notified" | "acknowledged" | "in_progress" | "resolved" | "closed";
export type Severity = "low" | "medium" | "high" | "critical";
export type RegistryStatus = "pending" | "submitting" | "retry_scheduled" | "submitted" | "registered" | "failed";
export type Outcome = "INTEGRITY_CONFIRMED" | "INTEGRITY_COMPROMISED" | "EVIDENCE_NOT_FOUND" | "REGISTRY_UNAVAILABLE" | "VERIFICATION_INCOMPLETE";

export interface Membership { organization_id: string; organization_name: string; slug: string; role: string }
export interface Session {
  user: { id: string; email: string; full_name: string };
  csrf_token: string;
  active_organization: { id: string; name: string; slug: string; role: string } | null;
  memberships: Membership[];
  permissions: string[];
}
export interface Paginated<T> { items: T[]; total: number; page: number; page_size: number }
export interface OrgRef { id: string; name: string | null }

export interface Incident {
  id: string; reference: string; title: string; description: string; severity: Severity; status: IncidentStatus;
  side: "reporter" | "recipient" | null; reporting_organization: OrgRef; notified_organization: OrgRef | null;
  created_at: string; updated_at: string; reported_at: string | null; notified_at: string | null;
  acknowledged_at: string | null; resolved_at: string | null; closed_at: string | null;
  can_edit: boolean; can_report: boolean; allowed_transitions: string[];
  stats?: { evidence: number; acknowledgments: number };
}
export interface RegistryInfo {
  record_id: string; status: RegistryStatus; external_id: string | null; registered_at: string | null;
  readback_verified_at: string | null; registry_endpoint: string | null; last_error_code: string | null; attempts: number | null;
}
export interface SigningKey {
  key_id: string; algorithm: "Ed25519"; public_key: string; display_name: string;
  status: "active" | "revoked"; created_at: string; proof_of_possession_verified_at: string | null; revoked_at: string | null;
}
export interface SigningKeyProofChallenge {
  challenge_id: string; challenge: Record<string, string>; expires_at: string;
}
export interface HandoverAnchor {
  status?: string; state?: string; tar_id: string | null; tar_version: number | null;
  registry_checksum: string | null; blockchain_checksum?: string | null;
  readback_verified_at?: string | null; payload_check?: string; blockchain_check?: string;
}
export type HandoverStatus = "draft" | "pending_registry" | "pending_acknowledgment" | "receipt_pending_registry"
  | "accepted" | "rejected" | "verification_incomplete" | "revoked";
export interface Handover {
  id: string; status: HandoverStatus; incident_id: string; capsule_id: string; capsule_version_id: string;
  sender_organization_id: string; receiver_organization_id: string; commitment: Record<string, unknown>;
  signature: { algorithm: "Ed25519"; key_id: string; public_key: string | null; value: string | null };
  capsule_anchor: HandoverAnchor | null; commitment_anchor: HandoverAnchor | null;
  receiver_verification: { schema: string; decision: "ACCEPTED" | "REJECTED"; items: {
    evidence_id: string; evidence_version_id: string; expected_sha256: string; received_sha256: string | null;
    expected_size_bytes: number; received_size_bytes: number | null; error_code: string | null;
    merkle_proof: string; file_integrity: string;
  }[]; rejection_reason: string | null } | null;
  receiver_receipt: { payload: Record<string, unknown>; signature: {
    algorithm: "Ed25519"; key_id: string; public_key: string | null; value: string | null;
  } } | null;
  receipt_anchor: HandoverAnchor | null; created_at: string; signed_at: string | null;
}
export interface HandoverFileCheck {
  evidence_version_id: string; sha256?: string; size_bytes?: number;
  error_code?: "download_failed" | "file_unavailable";
}
export interface HandoverPackage {
  handover_id: string; capsule_id: string; capsule_version: number; manifest: CapsuleManifest;
  manifest_sha256: string; merkle_algorithm: string; merkle_root: string;
  items: { leaf: CapsuleManifestLeaf; proof: CapsuleProof["proof"]; filename: string; download_url: string }[];
  sender_commitment: Record<string, unknown>;
  sender_signature: { algorithm: "Ed25519"; key_id: string; public_key: string; value: string };
}
export interface ReceiverChallenge {
  handover_id: string; verification_summary: Handover["receiver_verification"];
  receipt_payload: Record<string, unknown>; expires_at: string;
}
export interface EvidenceVersion {
  id: string; version_number: number; original_filename: string; size_bytes: number; sha256: string;
  mime_type: string; detected_kind: string; created_at: string; registry: RegistryInfo | null;
}
export interface Evidence {
  id: string; incident_id: string; incident_reference: string | null; title: string; description: string;
  visibility: "private" | "shared"; is_owner: boolean; owner_organization: OrgRef; created_at: string;
  versions: EvidenceVersion[]; latest_version: EvidenceVersion | null;
}
export interface CapsuleDraftItem {
  evidence_id: string; evidence_version_id: string; version_number: number; sha256: string; size_bytes: number; added_at: string;
}
export interface CapsuleRegistry {
  status: RegistryStatus; tar_id: string | null; tar_version: number | null; registry_checksum: string | null;
  readback_verified_at: string | null; last_error_code: string | null;
}
export interface CapsuleLatestVersion {
  version_number: number; merkle_algorithm: string; merkle_root: string; manifest_sha256: string;
  evidence_count: number; sealed_at: string; registry: CapsuleRegistry | null;
}
export interface EvidenceCapsule {
  id: string; incident_id: string; title: string; description: string; status: "draft" | "sealed";
  created_at: string; updated_at: string; draft_items: CapsuleDraftItem[]; latest_version: CapsuleLatestVersion | null;
}
export interface CapsuleManifestLeaf {
  schema: string; capsuleId: string; incidentReference: string; evidenceId: string; evidenceVersionId: string;
  evidenceVersion: number; sha256: string; sizeBytes: number;
}
export interface CapsuleManifest {
  schema: string; capsuleId: string; incidentReference: string; version: number; merkleAlgorithm: string;
  merkleRoot: string; evidenceCount: number; sealedAt: string;
  items: { leaf: CapsuleManifestLeaf; leafHash: string }[];
}
export interface CapsuleVersion {
  capsule_id: string; incident_id: string; version_id: string; version_number: number; merkle_algorithm: string;
  merkle_root: string; manifest_sha256: string; evidence_count: number; sealed_at: string; manifest: CapsuleManifest;
  registry: CapsuleRegistry | null; tar_payload_sha256: string | null; blockchain_checksum: string | null;
}
export interface CapsuleProof {
  capsule_id: string; version_number: number; merkle_root: string; leaf: CapsuleManifestLeaf;
  proof: { algorithm: string; evidenceVersionId: string; leafHash: string; leafIndex: number; leafCount: number; siblings: { side: "left" | "right" | "promote"; hash?: string }[] };
  proof_valid: boolean;
}
export interface CapsuleVerification {
  outcome: "VERIFIED" | "INTEGRITY_COMPROMISED" | "REGISTRY_UNAVAILABLE" | "VERIFICATION_INCOMPLETE";
  capsule_id: string; version_id: string; version_number: number; evidence_count: number;
  document_integrity: string; capsule_integrity: string; manifest_sha256: string; merkle_algorithm: string;
  merkle_root: string; registry_payload_sha256: string | null; tar_payload_sha256: string | null;
  registry_checksum: string | null; blockchain_checksum: string | null; registry_payload_check: string;
  blockchain_check: string; tar_id: string | null; tar_version: number | null; registry_state: string;
  registry_status: string; history_integrity: { ok: boolean; checked: number; head_seq: number | null; head_hash: string | null; error_code: string | null; error_seq: number | null };
  history_anchor_status: string; history_anchor_covers_seal: boolean; findings: string[]; verified_at: string;
}
export interface ChainStatus {
  ok: boolean; checked: number; head_seq: number | null; head_hash: string | null;
  error_code: string | null; error_seq: number | null; anchors_source?: string; anchors_used?: number;
}
export interface TimelineEvent {
  id: string; seq: number; event_type: string; actor_user_id: string | null; actor_name: string | null;
  organization_id: string | null; organization_name: string | null; object_type: string; object_id: string | null;
  payload: Record<string, unknown>; created_at: string; prev_hash: string; event_hash: string;
}
export interface Timeline { events: TimelineEvent[]; total_events: number; hidden_events: number; chain: ChainStatus }
export interface Ack {
  id: string; incident_id: string; incident_reference: string | null; incident_title: string | null;
  action: "acknowledged" | "rejected" | "commented"; comment: string; scope: "receipt_only";
  organization: OrgRef; user: { id: string; name: string | null }; created_at: string;
  evidence: { id: string; title: string; version_number: number | null } | null;
  cryptographic_reference: { evidence_sha256: string | null; referenced_event_hash: string | null; event_id: string; event_hash: string | null };
}
export interface PendingIncident { id: string; reference: string; title: string; severity: Severity; status: IncidentStatus; reporting_organization: string | null; notified_at: string | null }
export interface PendingAcks {
  incidents: PendingIncident[];
  evidence: { incident: PendingIncident; evidence_id: string; evidence_title: string; version_id: string; version_number: number; sha256: string; filename: string; created_at: string }[];
}
export interface VerificationResult {
  outcome: Outcome; local_check: string; registry_check: string; findings: string[]; computed_sha256: string;
  registry_payload_check: string; blockchain_check: string; registry_payload_sha256: string | null;
  registry_checksum: string | null; blockchain_checksum: string | null; tar_version: number | null;
  recorded_sha256: string | null; history_integrity: "ok" | "broken" | "not_checked"; verified_at: string;
  evidence: { id: string; title: string; incident_id: string; incident_reference: string; version_id: string; version_number: number } | null;
  registry: { status: RegistryStatus; external_id: string | null; registry_endpoint: string | null; readback_verified_at: string | null } | null;
  chain: ChainStatus | null;
}
export interface Member { id: string; user_id: string; email: string; full_name: string; role: string; joined_at: string; is_self: boolean }
export interface Invitation { id: string; email: string; role: string; status: string; created_at: string; expires_at: string; accept_url?: string; email_sent?: boolean }
export interface NotificationItem { id: string; kind: string; title: string; body: string; object_type: string | null; object_id: string | null; created_at: string; read_at: string | null }
export interface AuditEntry {
  id: string; seq: number; event_type: string; actor_name: string | null; object_type: string; object_id: string | null;
  payload: Record<string, unknown>; created_at: string; prev_hash: string; event_hash: string;
}
export interface RegistryRecordOut {
  id: string; subject_type: string; subject_id: string; incident_id: string | null; status: RegistryStatus; attempts: number;
  ambiguous_attempts: number; possible_duplicate: boolean; next_attempt_at: string; last_attempt_at: string | null;
  last_error_code: string | null; last_error_message: string | null; external_id: string | null; external_receipt: string | null;
  registry_endpoint: string | null; external_checksum: string | null; external_version: number | null;
  registered_at: string | null; readback_verified_at: string | null; created_at: string;
}
export interface IntegrationStatus {
  mode: "not_configured" | "misconfigured" | "configured"; problems: string[]; endpoint_host: string | null;
  blockchain_endpoint_host: string | null; blockchain_configured: boolean;
  counts: Record<RegistryStatus, number>; last_registered_at: string | null; last_readback_verified_at: string | null;
  round_trip_verified: boolean; last_error: { code: string; message: string; at: string | null } | null;
  contract: { create_path: string | null; create_path_basis: string; read_path_template: string | null; read_path_basis: string;
    checksum_method: string; checksum_basis: string; api_key_configured: boolean; auth_header_configured: boolean; auth_basis: string };
}
export interface DashboardData {
  incidents: { total: number; by_status: Record<string, number> };
  evidence: { owned: number; registered: number; registration_in_progress: number; registration_failed: number; verified: number };
  pending_acknowledgments: { incidents: number; evidence: number; total: number };
  handovers: { total: number; outgoing: number; incoming: number; signed_commitments: number; awaiting_receiver: number; by_status: Record<string, number> };
  recent_exchange_activity: { id: string; event_type: string; incident_id: string; incident_reference: string; organization_name: string; created_at: string }[];
  recent_activity: { id: string; event_type: string; incident_id: string; incident_reference: string; organization_name: string; created_at: string }[];
  registry: { mode: IntegrationStatus["mode"]; round_trip_verified: boolean; blockchain_configured: boolean;
    last_readback_verified_at: string | null; endpoint_host: string | null; counts: Record<string, number>; last_error: IntegrationStatus["last_error"] };
}
export interface SessionRow { id: string; created_at: string; last_seen_at: string; ip: string | null; user_agent: string | null; current: boolean }
