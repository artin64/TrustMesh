import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Badge } from "../components/badges";
import { Hash } from "../components/Fingerprint";
import { Alert, Button, Card, Empty, Field, Input, Loading, PageHeader, Select } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg, fmtBytes, fmtDate, humanize } from "../lib/format";
import type { CapsuleProof, CapsuleVerification, CapsuleVersion, Evidence, EvidenceCapsule, Incident, Paginated } from "../lib/types";

function Outcome({ value }: { value: CapsuleVerification["outcome"] }) {
  const state = {
    VERIFIED: { tone: "success" as const, label: "VERIFIED", text: "Local evidence, Registry, blockchain and incident history anchor checks all passed." },
    INTEGRITY_COMPROMISED: { tone: "error" as const, label: "INTEGRITY COMPROMISED", text: "A mismatch was found. Review the findings before relying on this result." },
    REGISTRY_UNAVAILABLE: { tone: "warn" as const, label: "REGISTRY UNAVAILABLE", text: "The independent check could not run. This does not prove tampering." },
    VERIFICATION_INCOMPLETE: { tone: "warn" as const, label: "VERIFICATION INCOMPLETE", text: "One or more required checks could not be completed." },
  }[value];
  return <Alert kind={state.tone}><strong>{state.label}</strong><p className="mt-1">{state.text}</p></Alert>;
}

function Check({ label, value, successValue = "match" }: { label: string; value: string; successValue?: string }) {
  const tone = value === successValue || value === "ok" ? "ok" : value === "mismatch" ? "bad" : "warn";
  return <div className="flex flex-wrap items-center justify-between gap-2 border-b border-paper-edge py-2 last:border-0"><span className="text-sm text-mute">{label}</span><Badge tone={tone}>{humanize(value || "not confirmed")}</Badge></div>;
}

export default function EvidenceCapsules() {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [incidentId, setIncidentId] = useState("");
  const [capsuleId, setCapsuleId] = useState("");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [evidenceVersionId, setEvidenceVersionId] = useState("");
  const [proofVersionId, setProofVersionId] = useState("");

  const incidents = useQuery({ queryKey: ["incidents", "capsules"], queryFn: () => api.get<Paginated<Incident>>("/incidents", { page_size: 100 }) });
  const capsules = useQuery({
    queryKey: ["capsules", incidentId], enabled: Boolean(incidentId),
    queryFn: () => api.get<Paginated<EvidenceCapsule>>(`/incidents/${incidentId}/capsules`, { page_size: 100 }),
  });
  const evidence = useQuery({
    queryKey: ["evidence", "capsule", incidentId], enabled: Boolean(incidentId),
    queryFn: async () => (await api.get<{ items: Evidence[] }>(`/incidents/${incidentId}/evidence`)).items,
  });
  const capsule = useQuery({
    queryKey: ["capsule", capsuleId], enabled: Boolean(capsuleId),
    queryFn: () => api.get<EvidenceCapsule>(`/capsules/${capsuleId}`),
  });
  const latest = capsule.data?.latest_version;
  const version = useQuery({
    queryKey: ["capsule-version", capsuleId, latest?.version_number], enabled: Boolean(capsuleId && latest),
    queryFn: () => api.get<CapsuleVersion>(`/capsules/${capsuleId}/versions/${latest!.version_number}`),
  });
  const proof = useQuery({
    queryKey: ["capsule-proof", capsuleId, latest?.version_number, proofVersionId],
    enabled: Boolean(capsuleId && latest && proofVersionId),
    queryFn: () => api.get<CapsuleProof>(`/capsules/${capsuleId}/versions/${latest!.version_number}/proof/${proofVersionId}`),
  });

  const refreshCapsules = async (id = capsuleId) => {
    await Promise.all([
      qc.invalidateQueries({ queryKey: ["capsules", incidentId] }),
      id ? qc.invalidateQueries({ queryKey: ["capsule", id] }) : Promise.resolve(),
      id ? qc.invalidateQueries({ queryKey: ["capsule-version", id] }) : Promise.resolve(),
    ]);
  };
  const create = useMutation({
    mutationFn: () => api.post<EvidenceCapsule>(`/incidents/${incidentId}/capsules`, { title: title.trim(), description: description.trim() }),
    onSuccess: async (created) => { setCapsuleId(created.id); setTitle(""); setDescription(""); await refreshCapsules(created.id); },
  });
  const addItem = useMutation({
    mutationFn: () => api.post<EvidenceCapsule>(`/capsules/${capsuleId}/items`, { evidence_version_id: evidenceVersionId }),
    onSuccess: async () => { setEvidenceVersionId(""); await refreshCapsules(); },
  });
  const removeItem = useMutation({
    mutationFn: (id: string) => api.del<EvidenceCapsule>(`/capsules/${capsuleId}/items/${id}`),
    onSuccess: () => refreshCapsules(),
  });
  const seal = useMutation({ mutationFn: () => api.post<CapsuleVersion>(`/capsules/${capsuleId}/seal`), onSuccess: () => refreshCapsules() });
  const startDraft = useMutation({ mutationFn: () => api.post<EvidenceCapsule>(`/capsules/${capsuleId}/draft`), onSuccess: () => refreshCapsules() });
  const verify = useMutation({
    mutationFn: () => api.post<CapsuleVerification>(`/capsules/${capsuleId}/versions/${latest!.version_number}/verify`),
    onSuccess: async () => { await refreshCapsules(); },
  });

  const selectedIncident = incidents.data?.items.find((item) => item.id === incidentId);
  const chosenEvidence = (evidence.data ?? []).filter((item) => item.is_owner);
  const availableVersions = chosenEvidence.flatMap((item) => item.versions.map((v) => ({
    id: v.id, evidence: item, version: v,
  })));
  const selectedIsInDraft = capsule.data?.draft_items.some((item) => item.evidence_version_id === evidenceVersionId) ?? false;
  const errors = [
    create.isError ? create.error : null, addItem.isError ? addItem.error : null,
    removeItem.isError ? removeItem.error : null, seal.isError ? seal.error : null,
    startDraft.isError ? startDraft.error : null, verify.isError ? verify.error : null,
  ].filter(Boolean);

  return (
    <>
      <PageHeader eyebrow="Evidence integrity / capsule builder" title="Evidence Capsules" subtitle="Build an immutable, versioned evidence set. The sealed manifest fixes the included bytes before any Registry check is reported." />
      <div className="capsule-workspace space-y-5">
        <section aria-label="Capsule lifecycle" className="grid gap-3 rounded-md border border-paper-edge bg-ink-900 px-4 py-4 text-white sm:grid-cols-3 sm:px-5">
          {["Select incident", "Assemble exact versions", "Seal · inspect proofs"].map((step, index) => <div key={step} className="flex items-center gap-3">
            <span className="flex h-7 w-7 shrink-0 items-center justify-center border border-signal/50 font-mono text-[12px] text-signal">0{index + 1}</span>
            <span className="text-xs font-medium tracking-wide text-ink-200">{step}</span>
            {index < 2 && <span aria-hidden="true" className="ml-auto hidden h-px flex-1 bg-white/15 sm:block" />}
          </div>)}
        </section>
        {errors.map((error, i) => <Alert key={i} kind="error">{errMsg(error)}</Alert>)}
        <Card title="1 · Incident and capsule">
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="Incident" htmlFor="capsule-incident" hint="A capsule can only contain evidence versions for this incident that are owned by the active organization.">
              <Select id="capsule-incident" value={incidentId} onChange={(e) => { setIncidentId(e.target.value); setCapsuleId(""); setProofVersionId(""); verify.reset(); }}>
                <option value="">— Select an incident —</option>
                {(incidents.data?.items ?? []).map((item) => <option key={item.id} value={item.id}>{item.reference} · {item.title}</option>)}
              </Select>
            </Field>
            <Field label="Existing capsule" htmlFor="capsule-select">
              <Select id="capsule-select" value={capsuleId} disabled={!incidentId || capsules.isLoading} onChange={(e) => { setCapsuleId(e.target.value); setProofVersionId(""); verify.reset(); }}>
                <option value="">— Create or select a capsule —</option>
                {(capsules.data?.items ?? []).map((item) => <option key={item.id} value={item.id}>{item.title} · {item.status}{item.latest_version ? ` · v${item.latest_version.version_number}` : ""}</option>)}
              </Select>
              {capsules.isError && <p role="alert" className="mt-1 text-xs text-bad">{errMsg(capsules.error)}</p>}
            </Field>
          </div>
          {incidentId && can("incident:write") && <form className="mt-5 grid gap-3 border-t border-paper-edge pt-4 md:grid-cols-[1fr_1fr_auto] md:items-end" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
            <Field label="Capsule title" htmlFor="capsule-title"><Input id="capsule-title" minLength={3} maxLength={200} required value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. Incident evidence package" /></Field>
            <Field label="Description (optional)" htmlFor="capsule-description"><Input id="capsule-description" maxLength={5000} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Purpose of this package" /></Field>
            <Button type="submit" loading={create.isPending}>Create draft</Button>
          </form>}
          {!incidentId && incidents.isLoading && <Loading label="Loading incidents…" />}
          {incidents.isError && <p role="alert" className="mt-3 text-sm text-bad">{errMsg(incidents.error)}</p>}
          {incidents.data?.items.length === 0 && <p className="mt-3 text-sm text-mute">No incidents are visible to this organization.</p>}
        </Card>

        {capsuleId && capsule.isLoading && <Loading label="Loading capsule…" />}
        {capsule.data && <>
          <Card title="2 · Snapshot contents" actions={<Badge tone={capsule.data.status === "sealed" ? "brand" : "warn"}>{capsule.data.status === "sealed" ? "Sealed" : "Mutable draft"}</Badge>}>
            <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
              <div><h2 className="font-semibold text-ink-900">{capsule.data.title}</h2>{capsule.data.description && <p className="mt-1 text-sm text-mute">{capsule.data.description}</p>}
                <p className="mt-1 text-xs text-mute">{selectedIncident?.reference ?? "Incident"} · created {fmtDate(capsule.data.created_at)}</p></div>
              <div className="flex flex-wrap gap-2">
                {capsule.data.status === "draft" && can("incident:write") && can("registry:manage") && <Button variant="secondary" disabled={!capsule.data.draft_items.length} loading={seal.isPending} onClick={() => seal.mutate()}>Seal and create version</Button>}
                {capsule.data.status === "sealed" && can("incident:write") && <Button variant="secondary" loading={startDraft.isPending} onClick={() => startDraft.mutate()}>Start next version draft</Button>}
              </div>
            </div>
            {capsule.data.status === "draft" && can("incident:write") && <>
              <div className="grid gap-3 md:grid-cols-[1fr_auto] md:items-end">
                <Field label="Evidence version to add" htmlFor="capsule-evidence" hint="Only evidence versions owned by your organization can be sealed into this capsule.">
                  <Select id="capsule-evidence" value={evidenceVersionId} onChange={(e) => setEvidenceVersionId(e.target.value)}>
                    <option value="">— Select evidence and version —</option>
                    {availableVersions.map(({ id, evidence: ev, version: v }) => <option key={id} value={id}>{ev.title} · v{v.version_number} · {v.original_filename} · {fmtBytes(v.size_bytes)}</option>)}
                  </Select>
                </Field>
                <Button disabled={!evidenceVersionId || selectedIsInDraft || !availableVersions.length} loading={addItem.isPending} onClick={() => addItem.mutate()}>{selectedIsInDraft ? "Already in draft" : "Add version"}</Button>
              </div>
              {evidence.isLoading && <p className="mt-3 text-sm text-mute">Loading evidence…</p>}
              {evidence.isError && <Alert kind="error" className="mt-3">{errMsg(evidence.error)}</Alert>}
              {!evidence.isLoading && !evidence.isError && !availableVersions.length && <p className="mt-3 text-sm text-mute">This incident has no evidence versions owned by your organization.</p>}
              {capsule.data.draft_items.length > 0 ? <div className="mt-4 overflow-x-auto rounded-lg border border-paper-edge"><table className="w-full text-left"><thead><tr><th className="th">Evidence version</th><th className="th">Size</th><th className="th">Document SHA-256</th><th className="th" /></tr></thead><tbody>
                {capsule.data.draft_items.map((item) => { const ev = chosenEvidence.find((x) => x.id === item.evidence_id); const v = ev?.versions.find((x) => x.id === item.evidence_version_id); return <tr className="rowline" key={item.evidence_version_id}><td className="td"><p className="font-medium">{ev?.title ?? "Evidence"}</p><p className="text-xs text-mute">{v?.original_filename ?? `Version ${item.version_number}`} · v{item.version_number}</p></td><td className="td">{fmtBytes(item.size_bytes)}</td><td className="td"><Hash value={item.sha256} /></td><td className="td text-right"><Button variant="ghost" className="min-h-10 px-3 text-bad" loading={removeItem.isPending} onClick={() => removeItem.mutate(item.evidence_version_id)}>Remove</Button></td></tr>; })}
              </tbody></table></div> : <Empty title="Draft is empty" hint="Add at least one evidence version before sealing." />}
            </>}
            {capsule.data.status === "sealed" && <Alert kind="info" className="mt-3">A sealed version cannot be edited. Start a new version to make changes; the earlier snapshot remains immutable.</Alert>}
          </Card>

          {latest && <Card title={`3 · Sealed version v${latest.version_number}`} actions={<div className="flex flex-wrap items-center gap-2"><Badge tone="neutral">{latest.evidence_count} evidence</Badge><Badge tone="neutral" title="Registration status is not a verification result.">{latest.registry?.status ? `Registry · ${humanize(latest.registry.status)}` : "Registry · queued"}</Badge>{can("evidence:verify") && can("registry:read") && <Button loading={verify.isPending} onClick={() => { verify.reset(); verify.mutate(); }}>Verify version</Button>}</div>}>
            <p className="mb-4 text-xs text-mute">Sealed {fmtDate(latest.sealed_at)} · {latest.merkle_algorithm}</p>
            {version.isLoading ? <Loading label="Loading manifest…" /> : version.isError ? <Alert kind="error">{errMsg(version.error)}</Alert> : version.data && <div className="grid gap-4 md:grid-cols-2">
              <div className="space-y-3 text-sm"><div><p className="text-xs text-mute">Merkle root</p><Hash value={version.data.merkle_root} full /></div><div><p className="text-xs text-mute">Manifest SHA-256</p><Hash value={version.data.manifest_sha256} full /></div><div><p className="text-xs text-mute">TAR payload SHA-256</p><Hash value={version.data.tar_payload_sha256} full /></div><div><p className="text-xs text-mute">Blockchain checksum</p><Hash value={version.data.blockchain_checksum} full /></div>
                {version.data.registry?.tar_id && <p className="break-all text-xs text-mute">TAR ID: <span className="font-mono">{version.data.registry.tar_id}</span> · v{version.data.registry.tar_version ?? "?"}</p>}
                <p className="text-xs text-mute">These fields show stored values only. Only the complete check below can return VERIFIED.</p>
              </div>
              <Field label="Merkle inclusion proof" htmlFor="capsule-proof">
                <Select id="capsule-proof" value={proofVersionId} onChange={(e) => setProofVersionId(e.target.value)}><option value="">— Select evidence —</option>{version.data.manifest.items.map(({ leaf }) => <option key={leaf.evidenceVersionId} value={leaf.evidenceVersionId}>{leaf.incidentReference} · v{leaf.evidenceVersion} · {leaf.sha256.slice(0, 12)}…</option>)}</Select>
                <p className="mt-1 text-xs text-mute">This proof demonstrates inclusion in this Merkle root; it does not replace Registry verification.</p>
                {proof.isLoading && <div className="mt-3"><Loading label="Building proof…" /></div>}
                {proof.isError && <Alert kind="error" className="mt-3">{errMsg(proof.error)}</Alert>}
                {proof.data && <div className="mt-3 space-y-2 rounded-md border border-paper-edge bg-paper p-3 text-xs"><Badge tone={proof.data.proof_valid ? "ok" : "bad"}>{proof.data.proof_valid ? "Inclusion proof valid" : "Inclusion proof invalid"}</Badge><p>Leaf hash: <Hash value={proof.data.proof.leafHash} /></p><p>Position {proof.data.proof.leafIndex + 1} / {proof.data.proof.leafCount}</p><ol className="list-inside list-decimal space-y-1">{proof.data.proof.siblings.map((step, i) => <li key={`${step.side}-${i}`}>{step.side === "promote" ? "Promote (no sibling)" : `${step.side} sibling`} {step.hash && <Hash value={step.hash} />}</li>)}</ol><p className="break-all">Document SHA-256: {proof.data.leaf.sha256}</p></div>}
              </Field>
            </div>}
            {verify.isError && <Alert kind="error" className="mt-4">{errMsg(verify.error)}</Alert>}
            {verify.data && <div className="mt-4 space-y-4"><Outcome value={verify.data.outcome} />
              {verify.data.findings.length > 0 && <div className="rounded-md border border-warn/30 bg-warn-bg p-4"><h3 className="text-sm font-semibold">Verification findings</h3><ul className="mt-2 list-disc space-y-1 pl-5 text-sm">{verify.data.findings.map((item) => <li key={item} className="break-all">{humanize(item)}</li>)}</ul></div>}
              <div className="grid gap-x-6 md:grid-cols-2"><Check label="Local evidence integrity" value={verify.data.document_integrity} successValue="match" /><Check label="Manifest and Merkle tree" value={verify.data.capsule_integrity} successValue="match" /><Check label="TAR payload checksum" value={verify.data.registry_payload_check} /><Check label="Blockchain checksum" value={verify.data.blockchain_check} /><Check label="Incident history hash chain" value={verify.data.history_integrity.ok ? "ok" : "broken"} successValue="ok" /><Check label="Anchor covers capsule seal" value={verify.data.history_anchor_covers_seal ? "ok" : "not confirmed"} successValue="ok" /></div>
              <div className="grid gap-3 rounded-md bg-paper p-3 text-xs sm:grid-cols-2"><p>Manifest SHA-256 <Hash value={verify.data.manifest_sha256} /></p><p>Merkle root <Hash value={verify.data.merkle_root} /></p><p>TAR payload SHA-256 <Hash value={verify.data.registry_payload_sha256 ?? verify.data.tar_payload_sha256} /></p><p>Registry checksum <span className="break-all font-mono">{verify.data.registry_checksum ?? "not returned"}</span></p><p>Blockchain checksum <span className="break-all font-mono">{verify.data.blockchain_checksum ?? "not returned"}</span></p><p>Verified {fmtDate(verify.data.verified_at)}</p></div>
            </div>}
          </Card>}
          {!latest && <Alert kind="info">This capsule has no sealed version yet. Add evidence to the draft and seal it to create the first snapshot.</Alert>}
        </>}
        {incidentId && !capsules.isLoading && capsules.data?.items.length === 0 && <Empty title="No capsules for this incident yet" hint="Create a draft above to collect evidence versions." />}
        {capsules.isLoading && incidentId && <Loading label="Loading capsules…" />}
        {capsuleId && capsule.isError && <Alert kind="error">{errMsg(capsule.error)}</Alert>}
        <p className="text-xs text-mute">A registered TAR or its ID alone does not mean a capsule is verified. VERIFIED requires an exact Registry read-back, a matching blockchain checksum and a valid history anchor. If the real services are not running, verification will remain incomplete.</p>
      </div>
    </>
  );
}
