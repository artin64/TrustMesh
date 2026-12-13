import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Badge, handoverTone } from "../components/badges";
import { Alert, Button, Card, Empty, Field, Input, Loading, PageHeader, Select, Textarea } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg, fmtDate, fmtBytes, humanize } from "../lib/format";
import type { EvidenceCapsule, Handover, HandoverFileCheck, HandoverPackage, Incident, Paginated, ReceiverChallenge, SigningKey, SigningKeyProofChallenge } from "../lib/types";

const HANDOVER_SIGN_COMMAND = 'python scripts/handover_keys.py sign --private-file "<encrypted-key.pem>" --payload-file "trustmesh-payload.json"';
const KEY_PROOF_SIGN_COMMAND = 'python scripts/handover_keys.py sign --private-file "<encrypted-key.pem>" --payload-file "trustmesh-key-registration-challenge.json"';

function saveJson(filename: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2) + "\n"], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url; anchor.download = filename; anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function saveBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url; anchor.download = filename; anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function safeFilename(value: string, fallback: string): string {
  const cleaned = value.replace(/[\\/:*?"<>|\u0000-\u001f]/g, "_").trim().replace(/[. ]+$/g, "");
  return cleaned && cleaned !== "." ? cleaned.slice(0, 180) : fallback;
}

function sha256Hex(bytes: ArrayBuffer): Promise<string> {
  return crypto.subtle.digest("SHA-256", bytes).then((digest) =>
    Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("")
  );
}

function AnchorChecks({ title, anchor }: { title: string; anchor: Handover["capsule_anchor"] }) {
  return <div className="rounded-md border border-paper-edge px-3 py-3">
    <p className="text-xs font-semibold uppercase tracking-wide text-mute">{title}</p>
    {anchor ? <dl className="mt-2 space-y-1 text-xs">
      <div className="flex justify-between gap-3"><dt className="text-mute">Registry read-back</dt><dd className="font-medium">{humanize(anchor.state ?? anchor.status ?? "pending")}</dd></div>
      <div className="flex justify-between gap-3"><dt className="text-mute">TAR</dt><dd className="max-w-[65%] break-all text-right font-mono">{anchor.tar_id ?? "Not registered"}</dd></div>
      <div className="flex justify-between gap-3"><dt className="text-mute">Registry / chain</dt><dd>{humanize(anchor.payload_check ?? "not checked")} / {humanize(anchor.blockchain_check ?? "not checked")}</dd></div>
    </dl> : <p className="mt-2 text-xs text-mute">No Registry proof recorded yet.</p>}
  </div>;
}

export default function Handovers() {
  const { session, can } = useAuth();
  const qc = useQueryClient();
  const orgId = session?.active_organization?.id ?? "";
  const [selectedHandoverId, setSelectedHandoverId] = useState("");
  const [handoverSearch, setHandoverSearch] = useState("");
  const [handoverStatus, setHandoverStatus] = useState("");
  const [incidentId, setIncidentId] = useState("");
  const [capsuleId, setCapsuleId] = useState("");
  const [senderKeyId, setSenderKeyId] = useState("");
  const [receiverKeyId, setReceiverKeyId] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [keyName, setKeyName] = useState("");
  const [keyProofChallenge, setKeyProofChallenge] = useState<SigningKeyProofChallenge | null>(null);
  const [keyProofSignature, setKeyProofSignature] = useState("");
  const [senderSignature, setSenderSignature] = useState("");
  const [receiptSignature, setReceiptSignature] = useState("");
  const [decision, setDecision] = useState<"accepted" | "rejected">("accepted");
  const [rejectionReason, setRejectionReason] = useState("");
  const [fileChecks, setFileChecks] = useState<Record<string, HandoverFileCheck>>({});
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [challenge, setChallenge] = useState<ReceiverChallenge | null>(null);

  const handovers = useQuery({ queryKey: ["handovers"], queryFn: () => api.get<{ items: Handover[] }>("/handovers"), refetchInterval: 10_000 });
  const detail = useQuery({
    queryKey: ["handover", selectedHandoverId], enabled: Boolean(selectedHandoverId),
    queryFn: () => api.get<Handover>(`/handovers/${selectedHandoverId}`),
    refetchInterval: (query) => ["pending_registry", "receipt_pending_registry"].includes(query.state.data?.status ?? "") ? 5_000 : false,
  });
  const keys = useQuery({ queryKey: ["signing-keys"], queryFn: () => api.get<{ items: SigningKey[] }>("/organizations/current/signing-keys") });
  const incidents = useQuery({ queryKey: ["incidents", "handover-create"], queryFn: () => api.get<Paginated<Incident>>("/incidents", { page_size: 100 }) });
  const capsules = useQuery({
    queryKey: ["capsules", "handover-create", incidentId], enabled: Boolean(incidentId),
    queryFn: () => api.get<Paginated<EvidenceCapsule>>(`/incidents/${incidentId}/capsules`, { page_size: 100 }),
  });
  const packageQuery = useQuery({
    queryKey: ["handover-package", selectedHandoverId],
    enabled: Boolean(selectedHandoverId && detail.data?.receiver_organization_id === orgId
      && detail.data.status === "pending_acknowledgment" && can("handover:receive")),
    queryFn: () => api.get<HandoverPackage>(`/handovers/${selectedHandoverId}/package`),
    retry: false,
  });

  const activeKeys = useMemo(() => (keys.data?.items ?? []).filter((key) =>
    key.status === "active" && key.proof_of_possession_verified_at !== null), [keys.data]);
  const selectedIncident = (incidents.data?.items ?? []).find((incident) => incident.id === incidentId);
  const outgoingIncidents = (incidents.data?.items ?? []).filter((incident) => incident.side === "reporter" && incident.notified_organization);
  const selectedCapsule = (capsules.data?.items ?? []).find((capsule) => capsule.id === capsuleId);
  const registeredKey = (keys.data?.items ?? []).find((key) => key.key_id === receiverKeyId
    && key.status === "active" && key.proof_of_possession_verified_at !== null);
  const currentHandover = detail.data;
  const visibleHandovers = useMemo(() => {
    const needle = handoverSearch.trim().toLocaleLowerCase();
    return [...(handovers.data?.items ?? [])]
      .filter((item) => !handoverStatus || item.status === handoverStatus)
      .filter((item) => !needle || item.id.toLocaleLowerCase().includes(needle)
        || isForOrg(item, orgId).toLocaleLowerCase().includes(needle))
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  }, [handovers.data, handoverSearch, handoverStatus, orgId]);
  const isSender = currentHandover?.sender_organization_id === orgId;
  const isReceiver = currentHandover?.receiver_organization_id === orgId;
  const packageItems = packageQuery.data?.items ?? [];
  const allFilesChecked = packageItems.length > 0 && packageItems.every((item) => fileChecks[item.leaf.evidenceVersionId]);
  const allFilesMatch = allFilesChecked && packageItems.every((item) => {
    const check = fileChecks[item.leaf.evidenceVersionId];
    return check?.sha256 === item.leaf.sha256 && check.size_bytes === item.leaf.sizeBytes && !check.error_code;
  });

  const requestKeyProof = useMutation({
    mutationFn: () => api.post<SigningKeyProofChallenge>("/organizations/current/signing-keys/challenges", { public_key: publicKey.trim(), display_name: keyName.trim() }),
    onSuccess: (result) => { setKeyProofChallenge(result); setKeyProofSignature(""); },
  });
  const proveKey = useMutation({
    mutationFn: () => {
      if (!keyProofChallenge) throw new Error("Request a fresh key registration challenge first.");
      return api.post<SigningKey>(`/organizations/current/signing-keys/challenges/${keyProofChallenge.challenge_id}/verify`, { signature: keyProofSignature.trim() });
    },
    onSuccess: async (key) => { setPublicKey(""); setKeyName(""); setKeyProofChallenge(null); setKeyProofSignature(""); setSenderKeyId(key.key_id); setReceiverKeyId(key.key_id); await qc.invalidateQueries({ queryKey: ["signing-keys"] }); },
  });
  const revokeKey = useMutation({
    mutationFn: (keyId: string) => api.post<SigningKey>(`/organizations/current/signing-keys/${encodeURIComponent(keyId)}/revoke`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["signing-keys"] }),
  });
  const createHandover = useMutation({
    mutationFn: () => {
      if (!selectedIncident?.notified_organization?.id || !selectedCapsule?.latest_version || !senderKeyId) throw new Error("Select a reported incident, sealed Capsule, and active signing key.");
      return api.post<Handover>(`/capsules/${capsuleId}/versions/${selectedCapsule.latest_version.version_number}/handovers`, {
        receiver_organization_id: selectedIncident.notified_organization.id, sender_key_id: senderKeyId, idempotency_key: crypto.randomUUID(),
      });
    },
    onSuccess: async (handover) => { setSelectedHandoverId(handover.id); setSenderSignature(""); setChallenge(null); await qc.invalidateQueries({ queryKey: ["handovers"] }); },
  });
  const signCommitment = useMutation({
    mutationFn: () => api.post<Handover>(`/handovers/${selectedHandoverId}/commitment-signature`, { signature: senderSignature.trim() }),
    onSuccess: async (handover) => { setSenderSignature(""); qc.setQueryData(["handover", selectedHandoverId], handover); await qc.invalidateQueries({ queryKey: ["handovers"] }); },
  });
  const prepareReceipt = useMutation({
    mutationFn: () => {
      if (!registeredKey || !packageQuery.data || !allFilesChecked) throw new Error("Verify every Capsule file before preparing a receiver receipt.");
      return api.post<ReceiverChallenge>(`/handovers/${selectedHandoverId}/verification`, {
        receiver_key_id: receiverKeyId, decision, rejection_reason: decision === "rejected" ? rejectionReason.trim() : "",
        files: packageItems.map((item) => fileChecks[item.leaf.evidenceVersionId]),
      });
    },
    onSuccess: (result) => { setChallenge(result); setReceiptSignature(""); qc.invalidateQueries({ queryKey: ["handover", selectedHandoverId] }); },
  });
  const signReceipt = useMutation({
    mutationFn: () => api.post<Handover>(`/handovers/${selectedHandoverId}/receipt-signature`, { signature: receiptSignature.trim() }),
    onSuccess: async (handover) => { setReceiptSignature(""); setChallenge(null); qc.setQueryData(["handover", selectedHandoverId], handover); await qc.invalidateQueries({ queryKey: ["handovers"] }); },
  });
  const exportBundle = useMutation({
    mutationFn: () => api.get<Record<string, unknown>>(`/handovers/${selectedHandoverId}/bundle`),
    onSuccess: (bundle) => saveJson(`trustmesh-handover-${selectedHandoverId}-verification-bundle.json`, bundle),
  });

  async function receiveAndHash(item: HandoverPackage["items"][number]) {
    const versionId = item.leaf.evidenceVersionId;
    setDownloadingId(versionId);
    try {
      const response = await fetch(item.download_url, { credentials: "include", headers: { Accept: "application/octet-stream" } });
      if (!response.ok) throw new Error(`Download failed (${response.status})`);
      const bytes = await response.arrayBuffer();
      const hash = await sha256Hex(bytes);
      const blob = new Blob([bytes], { type: response.headers.get("content-type") ?? "application/octet-stream" });
      const filename = safeFilename(item.filename, `${versionId}.bin`);
      saveBlob(safeFilename(`${versionId}--${filename}`, `${versionId}.bin`), blob);
      setFileChecks((previous) => ({ ...previous, [versionId]: { evidence_version_id: versionId, sha256: hash, size_bytes: bytes.byteLength } }));
    } catch {
      setFileChecks((previous) => ({ ...previous, [versionId]: { evidence_version_id: versionId, error_code: "download_failed" } }));
    } finally { setDownloadingId(null); }
  }

  function selectHandover(id: string) {
    setSelectedHandoverId(id); setFileChecks({}); setChallenge(null); setReceiptSignature(""); setSenderSignature("");
  }

  const errors = [
    handovers.error, detail.error, keys.error, incidents.error, capsules.error, packageQuery.error,
    requestKeyProof.error, proveKey.error, revokeKey.error, createHandover.error, signCommitment.error, prepareReceipt.error, signReceipt.error, exportBundle.error,
  ].filter(Boolean) as Error[];

  if (!can("handover:read")) return <Alert kind="error">Your active role cannot read signed handovers.</Alert>;

  return <>
    <PageHeader eyebrow="Chain of custody / cross-organization transfer" title="Signed handovers" subtitle="Follow one immutable Capsule from the sender’s commitment to the receiver’s signed decision. Completion waits for exact Registry and chain read-backs." />
    <div className="handover-workspace space-y-5">
      <section aria-labelledby="handover-path-title" className="rounded-md border border-paper-edge bg-white px-4 py-4 sm:px-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div><p className="section-eyebrow">Protocol path</p><h2 id="handover-path-title" className="mt-1 text-sm font-semibold">Every decision leaves a verifiable step</h2></div>
          <p className="text-[12px] uppercase tracking-[0.12em] text-mute">Process guide · not a live status</p>
        </div>
        <ol className="grid gap-3 sm:grid-cols-4">
          {["Commitment signed", "Receiver hashes files", "Receipt signed", "Exact TAR + chain read-back"].map((label, index) => <li key={label} className="relative flex min-w-0 items-start gap-3 border-t border-paper-edge pt-3 sm:border-t-0 sm:border-l sm:pl-3 sm:pt-0">
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-ink-900 font-mono text-[12px] text-signal">0{index + 1}</span>
            <span className="pt-1 text-xs font-medium leading-5 text-ink-800">{label}</span>
          </li>)}
        </ol>
      </section>
      {errors.map((error, index) => <Alert key={`${error.message}-${index}`} kind="error">{errMsg(error)}</Alert>)}

      <Card title="Organization signing keys">
        <div className="grid gap-5 lg:grid-cols-[1fr_1fr]">
          <div className="space-y-3">
            <p className="text-sm text-mute">Generate the encrypted private key locally with the CLI. TrustMesh activates the public key only after a short-lived, one-use challenge is signed with that private key. Private key bytes stay on the key holder’s device.</p>
            <Field label="Public key (base64url)" htmlFor="handover-public-key"><Input id="handover-public-key" value={publicKey} onChange={(event) => setPublicKey(event.target.value)} disabled={Boolean(keyProofChallenge)} autoComplete="off" spellCheck={false} placeholder="43-character Ed25519 public key" /></Field>
            <Field label="Key label" htmlFor="handover-key-name"><Input id="handover-key-name" value={keyName} onChange={(event) => setKeyName(event.target.value)} disabled={Boolean(keyProofChallenge)} maxLength={80} placeholder="Security team transfer key" /></Field>
            <Button loading={requestKeyProof.isPending} disabled={!can("member:manage") || keyProofChallenge !== null || publicKey.trim().length !== 43} onClick={() => requestKeyProof.mutate()}>
              {can("member:manage") ? "Request key proof challenge" : "Administrator role required"}
            </Button>
            {keyProofChallenge && <div className="space-y-3 rounded-md border border-paper-edge bg-paper p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div><p className="text-sm font-semibold">Prove private-key possession</p><p className="text-xs text-mute">This challenge expires {fmtDate(keyProofChallenge.expires_at)} and can be used once.</p></div>
                <Button variant="secondary" onClick={() => saveJson("trustmesh-key-registration-challenge.json", keyProofChallenge.challenge)}>Download signed payload</Button>
              </div>
              <p className="text-xs text-mute">On the key holder’s trusted device, sign the downloaded JSON with the local encrypted key:</p>
              <pre className="overflow-x-auto rounded bg-ink px-3 py-2 font-mono text-[11px] text-paper">{KEY_PROOF_SIGN_COMMAND}</pre>
              <Field label="Challenge signature (base64url)" htmlFor="key-proof-signature"><Input id="key-proof-signature" value={keyProofSignature} onChange={(event) => setKeyProofSignature(event.target.value)} autoComplete="off" spellCheck={false} placeholder="Paste the signature from the local CLI output" /></Field>
              <div className="flex flex-wrap gap-2">
                <Button loading={proveKey.isPending} disabled={!can("member:manage") || keyProofSignature.trim().length !== 86} onClick={() => proveKey.mutate()}>Verify proof and activate key</Button>
                <Button variant="ghost" disabled={proveKey.isPending} onClick={() => { setKeyProofChallenge(null); setKeyProofSignature(""); }}>Discard challenge</Button>
              </div>
            </div>}
          </div>
          <div>
            {keys.isLoading ? <Loading label="Loading organization keys…" /> : (keys.data?.items ?? []).length === 0 ? <Empty title="No organization keys registered" hint="Create a locally encrypted Ed25519 key and register its public key to sign a transfer." /> :
              <ul className="divide-y divide-paper-edge rounded-md border border-paper-edge">
                {(keys.data?.items ?? []).map((key) => <li key={key.key_id} className="flex flex-wrap items-center justify-between gap-3 p-3">
                  <div className="min-w-0"><p className="text-sm font-medium">{key.display_name || "Unlabeled key"} <Badge tone={key.status === "revoked" ? "neutral" : key.proof_of_possession_verified_at ? "ok" : "warn"}>{key.status === "revoked" ? "revoked" : key.proof_of_possession_verified_at ? "active · possession verified" : "proof required"}</Badge></p>
                    <p className="mt-1 break-all font-mono text-[11px] text-mute">{key.key_id}</p><p className="text-xs text-mute">Created {fmtDate(key.created_at)}{key.proof_of_possession_verified_at ? ` · possession verified ${fmtDate(key.proof_of_possession_verified_at)}` : " · cannot sign until possession is proved"}</p></div>
                  {key.status === "active" && can("member:manage") && <Button variant="danger" disabled={revokeKey.isPending} onClick={() => {
                    if (window.confirm(`Revoke ${key.display_name || key.key_id}? Revocation is permanent.`)) revokeKey.mutate(key.key_id);
                  }}>Revoke</Button>}
                </li>)}
              </ul>}
          </div>
        </div>
      </Card>

      {can("handover:create") && can("evidence:share") && can("registry:manage") && <Card title="Start a sender-signed transfer">
        <div className="grid gap-4 md:grid-cols-3">
          <Field label="Reported incident" htmlFor="handover-incident" hint="The notified organization becomes the receiver.">
            <Select id="handover-incident" value={incidentId} onChange={(event) => { setIncidentId(event.target.value); setCapsuleId(""); }}>
              <option value="">Select an incident</option>
              {outgoingIncidents.map((incident) => <option key={incident.id} value={incident.id}>{incident.reference} · {incident.title}</option>)}
            </Select>
          </Field>
          <Field label="Sealed Evidence Capsule" htmlFor="handover-capsule">
            <Select id="handover-capsule" value={capsuleId} disabled={!incidentId || capsules.isLoading} onChange={(event) => setCapsuleId(event.target.value)}>
              <option value="">Select a sealed Capsule</option>
              {(capsules.data?.items ?? []).filter((capsule) => capsule.latest_version).map((capsule) => <option key={capsule.id} value={capsule.id}>{capsule.title} · v{capsule.latest_version?.version_number}</option>)}
            </Select>
          </Field>
          <Field label="Sender key" htmlFor="handover-sender-key">
            <Select id="handover-sender-key" value={senderKeyId} onChange={(event) => setSenderKeyId(event.target.value)}>
              <option value="">Select an active key</option>
              {activeKeys.map((key) => <option key={key.key_id} value={key.key_id}>{key.display_name || key.key_id}</option>)}
            </Select>
          </Field>
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <Button loading={createHandover.isPending} disabled={!selectedCapsule?.latest_version || !selectedIncident?.notified_organization || !senderKeyId} onClick={() => createHandover.mutate()}>Create signed commitment draft</Button>
          {selectedIncident?.notified_organization && <span className="text-xs text-mute">Receiver: {selectedIncident.notified_organization.name} · {selectedIncident.notified_organization.id}</span>}
        </div>
      </Card>}

      <Card title="Transfer records" actions={<span className="text-xs text-mute" aria-live="polite">{visibleHandovers.length} shown · {(handovers.data?.items ?? []).length} total</span>}>
        {handovers.isLoading ? <Loading label="Loading signed handovers…" /> : (handovers.data?.items ?? []).length === 0 ? <Empty title="No handovers yet" hint="Create a signed transfer or wait for your organization to be selected as the receiving organization." /> :
          <>
            <div className="mb-3 grid gap-2 sm:grid-cols-[minmax(0,1fr)_13rem]">
              <Input aria-label="Search handovers" placeholder="Search transfer ID or direction" value={handoverSearch} onChange={(event) => setHandoverSearch(event.target.value)} />
              <Select aria-label="Filter handovers by status" value={handoverStatus} onChange={(event) => setHandoverStatus(event.target.value)}>
                <option value="">All statuses</option>
                {["draft", "pending_registry", "pending_acknowledgment", "receipt_pending_registry", "accepted", "rejected", "verification_incomplete"].map((status) => <option key={status} value={status}>{humanize(status)}</option>)}
              </Select>
            </div>
            {visibleHandovers.length === 0 ? <Empty title="No matching transfers" hint="Adjust or clear the search and status filters." action={<Button variant="secondary" onClick={() => { setHandoverSearch(""); setHandoverStatus(""); }}>Clear filters</Button>} /> :
              <div className="grid gap-2 xl:grid-cols-2">
                {visibleHandovers.map((item) => <button key={item.id} type="button" onClick={() => selectHandover(item.id)} aria-pressed={selectedHandoverId === item.id}
                  aria-label={`${isForOrg(item, orgId)} handover ${item.id}, ${humanize(item.status)}`}
                  className={`flex min-w-0 w-full flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-3 text-left ${selectedHandoverId === item.id ? "border-brand-600 bg-brand-50" : "border-paper-edge hover:bg-paper-deep"}`}>
                  <span className="min-w-0"><span className="block truncate font-mono text-xs">{item.id}</span><span className="mt-1 block text-xs text-mute">{isForOrg(item, orgId)} · {fmtDate(item.created_at)}</span></span>
                  <Badge tone={handoverTone(item.status)}>{humanize(item.status)}</Badge>
                </button>)}
              </div>}
          </>}
      </Card>

      {selectedHandoverId && <>
        {detail.isLoading && <Loading label="Verifying transfer anchors…" />}
        {currentHandover && <Card title={`Handover ${currentHandover.id}`} actions={<div className="flex flex-wrap items-center gap-2"><Button variant="secondary" loading={exportBundle.isPending} onClick={() => exportBundle.mutate()}>Download auditor bundle</Button><Badge tone={handoverTone(currentHandover.status)}>{humanize(currentHandover.status)}</Badge></div>}>
          <div className="space-y-4">
            {exportBundle.isSuccess && <Alert kind="info">The bundle was downloaded. TRUSTMESH has not run the independent auditor; offline verification must be performed separately with the auditor CLI.</Alert>}
            <div className="grid gap-3 sm:grid-cols-3 text-xs">
              <p><span className="text-mute">Sender organization</span><br /><span className="break-all font-mono">{currentHandover.sender_organization_id}</span></p>
              <p><span className="text-mute">Receiver organization</span><br /><span className="break-all font-mono">{currentHandover.receiver_organization_id}</span></p>
              <p><span className="text-mute">Capsule version</span><br /><span className="font-mono">{String(currentHandover.commitment.capsuleVersion ?? "—")}</span></p>
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <AnchorChecks title="Capsule anchor" anchor={currentHandover.capsule_anchor} />
              <AnchorChecks title="Sender commitment" anchor={currentHandover.commitment_anchor} />
              <AnchorChecks title="Receiver receipt" anchor={currentHandover.receipt_anchor} />
            </div>
            {isSender && currentHandover.status === "draft" && <div className="space-y-3 rounded-md border border-brand-600/20 bg-brand-50 p-4">
              <h3 className="text-sm font-semibold text-brand-700">Sign the exact sender commitment</h3>
              <p className="text-sm text-mute">Download the immutable payload, sign it with the encrypted local key, then paste only the CLI’s <code>signature</code> value below.</p>
              <Button variant="secondary" onClick={() => saveJson(`trustmesh-handover-${currentHandover.id}-commitment.json`, currentHandover.commitment)}>Download commitment JSON</Button>
              <p className="break-all rounded bg-white p-2 font-mono text-xs">{HANDOVER_SIGN_COMMAND}</p>
              <Field label="Ed25519 signature (base64url)" htmlFor="sender-signature"><Input id="sender-signature" value={senderSignature} onChange={(event) => setSenderSignature(event.target.value)} autoComplete="off" spellCheck={false} /></Field>
              <Button loading={signCommitment.isPending} disabled={senderSignature.trim().length !== 86} onClick={() => signCommitment.mutate()}>Verify and anchor sender signature</Button>
            </div>}

            {isReceiver && currentHandover.status === "pending_acknowledgment" && can("handover:receive") && <div className="space-y-4 rounded-md border border-paper-edge p-4">
              <div><h3 className="text-sm font-semibold">Receive and verify the sealed files</h3><p className="mt-1 text-sm text-mute">Each file is fetched once, hashed locally with SHA-256, and that same byte stream is offered as the download. An ACCEPTED receipt is available only when every received file matches the signed Capsule manifest.</p></div>
              {packageQuery.isLoading && <Loading label="Checking sender Registry anchors and loading manifest…" />}
              {packageQuery.isError && <Alert kind="warn">{errMsg(packageQuery.error)} <button type="button" className="ml-2 underline" onClick={() => void packageQuery.refetch()}>Retry</button> after the Registry service is available and both sender anchors pass live read-back checks.</Alert>}
              {packageQuery.data && <>
                <div className="flex flex-wrap gap-4 rounded-md bg-paper-deep p-3 text-xs">
                  <span>Capsule v{packageQuery.data.capsule_version}</span><span>{packageItems.length} evidence file(s)</span>
                  <span>Merkle root <code className="break-all">{packageQuery.data.merkle_root}</code></span>
                </div>
                <ul className="divide-y divide-paper-edge rounded-md border border-paper-edge">
                  {packageItems.map((item) => {
                    const id = item.leaf.evidenceVersionId; const check = fileChecks[id];
                    const matches = check?.sha256 === item.leaf.sha256 && check?.size_bytes === item.leaf.sizeBytes && !check?.error_code;
                    return <li key={id} className="flex flex-wrap items-center justify-between gap-3 p-3">
                      <div className="min-w-0"><p className="break-all text-sm font-medium">{item.filename || id}</p><p className="text-xs text-mute">{fmtBytes(item.leaf.sizeBytes)} · expected SHA-256 <code className="break-all">{item.leaf.sha256}</code></p>
                        {check && <p className={`mt-1 text-xs font-medium ${matches ? "text-ok" : "text-bad"}`}>{check.error_code ? "Download failed; include as rejection evidence" : `${matches ? "Hash matched" : "Hash mismatch"} · SHA-256 ${check.sha256} · ${fmtBytes(check.size_bytes ?? 0)}`}</p>}</div>
                      <Button variant="secondary" loading={downloadingId === id} disabled={Boolean(downloadingId)} onClick={() => void receiveAndHash(item)}>{check ? "Fetch and verify again" : "Fetch, hash, and download"}</Button>
                    </li>;
                  })}
                </ul>
                <div className="grid gap-4 md:grid-cols-2">
                  <Field label="Receiver signing key" htmlFor="receiver-signing-key"><Select id="receiver-signing-key" value={receiverKeyId} onChange={(event) => setReceiverKeyId(event.target.value)}>
                    <option value="">Select an active key</option>{activeKeys.map((key) => <option key={key.key_id} value={key.key_id}>{key.display_name || key.key_id}</option>)}
                  </Select></Field>
                  <Field label="Decision" htmlFor="receiver-decision"><Select id="receiver-decision" value={decision} onChange={(event) => setDecision(event.target.value as "accepted" | "rejected")}>
                    <option value="accepted">Accept only if every file matches</option><option value="rejected">Reject with a recorded reason</option>
                  </Select></Field>
                </div>
                {decision === "rejected" && <Field label="Reason for rejection" htmlFor="rejection-reason" hint="This reason is included in the signed, Registry-anchored receipt."><Textarea id="rejection-reason" value={rejectionReason} onChange={(event) => setRejectionReason(event.target.value)} maxLength={1000} /></Field>}
                <Button loading={prepareReceipt.isPending} disabled={!allFilesChecked || !registeredKey || (decision === "accepted" && !allFilesMatch) || (decision === "rejected" && rejectionReason.trim().length < 3)} onClick={() => prepareReceipt.mutate()}>
                  {decision === "accepted" && !allFilesMatch ? "Match all files before accepting" : "Prepare signed receiver receipt"}
                </Button>
              </>}
            </div>}

            {challenge && isReceiver && <div className="space-y-3 rounded-md border border-brand-600/20 bg-brand-50 p-4">
              <h3 className="text-sm font-semibold text-brand-700">Sign the receiver decision</h3>
              <Alert kind="info">{challenge.receipt_payload.outcome === "ACCEPTED" ? "All received file hashes match." : `Rejection: ${String(challenge.verification_summary?.rejection_reason ?? "")}`} The decision remains pending until its separate Registry TAR and on-chain checksum are read back exactly.</Alert>
              <Button variant="secondary" onClick={() => saveJson(`trustmesh-handover-${currentHandover?.id}-receipt.json`, challenge.receipt_payload)}>Download exact receipt payload</Button>
              <p className="break-all rounded bg-white p-2 font-mono text-xs">{HANDOVER_SIGN_COMMAND}</p>
              <Field label="Ed25519 receipt signature (base64url)" htmlFor="receipt-signature"><Input id="receipt-signature" value={receiptSignature} onChange={(event) => setReceiptSignature(event.target.value)} autoComplete="off" spellCheck={false} /></Field>
              <Button loading={signReceipt.isPending} disabled={receiptSignature.trim().length !== 86} onClick={() => signReceipt.mutate()}>Verify signature and register receipt</Button>
              <p className="text-xs text-mute">Challenge expires {fmtDate(challenge.expires_at)}. Create a new challenge if it expires before signing.</p>
            </div>}

            {currentHandover.status === "receipt_pending_registry" && <Alert kind="warn">The receiver signed the decision. TrustMesh is waiting for the receipt TAR, sender anchors, Registry checksums, and chain checksum to match on independent reads. This status is not acceptance.</Alert>}
            {currentHandover.status === "accepted" && <Alert kind="success"><strong>Accepted with anchored receipt.</strong> The receiver signature, exact receipt TAR read-back, sender commitment, Capsule, Registry checksums, and chain checksums passed.</Alert>}
            {currentHandover.status === "rejected" && <Alert kind="warn"><strong>Rejected with anchored receipt.</strong> This is the receiver’s recorded decision, not by itself a claim that evidence was altered. Reason: {currentHandover.receiver_verification?.rejection_reason ?? "See signed receiver receipt."}</Alert>}
            {currentHandover.status === "verification_incomplete" && <Alert kind="warn">Verification did not complete, so no acceptance is recorded. Review the Registry anchors and audit events before relying on this transfer.</Alert>}
            {currentHandover.receiver_receipt && <details className="rounded-md border border-paper-edge p-3"><summary className="cursor-pointer text-sm font-medium">Signed receiver receipt and verification summary</summary><pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap break-all rounded bg-paper-deep p-3 text-xs">{JSON.stringify({ payload: currentHandover.receiver_receipt.payload, signature: currentHandover.receiver_receipt.signature, verification: currentHandover.receiver_verification }, null, 2)}</pre></details>}
          </div>
        </Card>}
      </>}
    </div>
  </>;
}

function isForOrg(handover: Handover, orgId: string): string {
  if (handover.sender_organization_id === orgId) return "Outgoing";
  if (handover.receiver_organization_id === orgId) return "Incoming";
  return "Organization scoped";
}
