import type { ReactNode } from "react";
import { humanize } from "../lib/format";
import type { HandoverStatus, IncidentStatus, Outcome, RegistryStatus, Severity } from "../lib/types";
import { cx } from "./ui";

const TONES = { ok: "bg-ok-bg text-ok", bad: "bg-bad-bg text-bad", warn: "bg-warn-bg text-warn", neutral: "bg-mute-bg text-mute", brand: "bg-brand-50 text-brand-700" };
export type Tone = keyof typeof TONES;

const HANDOVER_TONE: Record<HandoverStatus, Tone> = {
  draft: "neutral",
  pending_registry: "warn",
  pending_acknowledgment: "warn",
  receipt_pending_registry: "warn",
  accepted: "ok",
  rejected: "bad",
  verification_incomplete: "warn",
  revoked: "bad",
};

/** Fail closed visually for an unknown or future protocol state. */
export function handoverTone(status: string): Tone {
  return HANDOVER_TONE[status as HandoverStatus] ?? "bad";
}

export function Badge({ tone = "neutral", children, title, className }: { tone?: Tone; children: ReactNode; title?: string; className?: string }) {
  return <span title={title} className={cx("inline-flex items-center whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium", TONES[tone], className)}>{children}</span>;
}

const STATUS: Record<IncidentStatus, Tone> = { draft: "neutral", reported: "brand", notified: "brand", acknowledged: "ok", in_progress: "warn", resolved: "ok", closed: "neutral" };
export const StatusBadge = ({ status }: { status: IncidentStatus }) => <Badge tone={STATUS[status]}>{humanize(status)}</Badge>;

const SEV: Record<Severity, Tone> = { low: "neutral", medium: "brand", high: "warn", critical: "bad" };
export const SeverityBadge = ({ severity }: { severity: Severity }) => <Badge tone={SEV[severity]}>{humanize(severity)}</Badge>;

const REG: Record<RegistryStatus, { tone: Tone; label: string }> = {
  pending: { tone: "neutral", label: "Queued" },
  submitting: { tone: "brand", label: "Submitting" },
  retry_scheduled: { tone: "warn", label: "Retry scheduled" },
  submitted: { tone: "warn", label: "Accepted · awaiting ID" },
  registered: { tone: "brand", label: "Registered" },
  failed: { tone: "bad", label: "Registration failed" },
};
export function RegistryBadge({ status }: { status: RegistryStatus | undefined }) {
  if (!status) return <Badge>No record</Badge>;
  const r = REG[status];
  return <Badge tone={r.tone} title="Registered means the registry returned a permanent identifier. It is not a verification.">{r.label}</Badge>;
}

export const OUTCOMES: Record<Outcome, { sq: string; en: string; tone: Tone; text: string }> = {
  INTEGRITY_CONFIRMED: { sq: "INTEGRITETI I KONFIRMUAR", en: "Integrity confirmed", tone: "ok",
    text: "The uploaded bytes match the recorded SHA-256 and the Registry read-back checks passed. This confirms byte integrity against the listed records; it does not establish that the evidence is true or prove who originally created it." },
  INTEGRITY_COMPROMISED: { sq: "INTEGRITETI I CENUAR", en: "Integrity compromised", tone: "bad",
    text: "An integrity comparison failed. See the findings below for the exact check; this result does not identify the cause of the mismatch." },
  EVIDENCE_NOT_FOUND: { sq: "DËSHMIA NUK U GJET", en: "Evidence not found", tone: "neutral",
    text: "No evidence with this identifier is available to your organization." },
  REGISTRY_UNAVAILABLE: { sq: "REGJISTRI NUK ËSHTË I DISPONUESHËM", en: "Registry unavailable", tone: "warn",
    text: "The registry could not be consulted, so the independent check was not made. This is not evidence of tampering." },
  VERIFICATION_INCOMPLETE: { sq: "VERIFIKIMI NUK U PËRFUNDUA", en: "Verification not completed", tone: "warn",
    text: "The check could not be completed (for example the evidence is not registered yet). This is not evidence of tampering." },
};
const BANNER: Record<string, string> = { ok: "border-ok bg-ok-bg text-ok", bad: "border-bad bg-bad-bg text-bad", warn: "border-warn bg-warn-bg text-warn", mute: "border-mute bg-mute-bg text-mute", neutral: "border-mute bg-mute-bg text-mute", brand: "border-brand-600 bg-brand-50 text-brand-700" };

export function OutcomeBanner({ outcome }: { outcome: Outcome }) {
  const o = OUTCOMES[outcome];
  return (
    <div role="status" data-testid="verification-outcome" data-outcome={outcome} className={cx("rounded-lg border-l-4 px-5 py-4", BANNER[o.tone])}>
      <p className="text-lg font-bold tracking-wide">{o.sq}</p>
      <p className="text-sm font-medium opacity-90">{o.en}</p>
      <p className="mt-2 text-sm text-ink-800">{o.text}</p>
    </div>
  );
}

export const FINDINGS: Record<string, string> = {
  document_differs_from_recorded_hash: "The SHA-256 of the file you uploaded differs from the hash recorded when the evidence was submitted.",
  registry_hash_differs_from_document: "The hash returned by the registry differs from the file you uploaded.",
  registry_hash_differs_from_recorded_hash: "The hash returned by the registry differs from the hash stored on this platform. The platform's own record may have been altered.",
  tar_payload_checksum_mismatch: "The canonical TAR payload does not match the checksum returned by the Registry.",
  blockchain_checksum_mismatch: "The Registry checksum does not match the checksum stored in the TAR smart contract.",
  blockchain_checksum_not_confirmed: "The TAR checksum could not be confirmed against the blockchain contract.",
  registry_payload_checksum_not_confirmed: "The Registry TAR payload checksum could not be confirmed.",
  audit_history_chain_broken: "The incident history hash chain failed verification. The evidence history may have been changed.",
  registry_unavailable: "The registry could not be reached (network error, timeout or server error). This is not evidence of tampering.",
  registry_not_configured: "No registry is configured on this deployment, so no independent check could be made.",
  registry_not_registered: "The evidence has not been registered in the registry (queued, failed, or awaiting a permanent identifier).",
  registry_not_found: "The registry has no record for the stored identifier.",
  registry_invalid_response: "The registry answered, but its answer could not be interpreted.",
};
