import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { z } from "zod";
import { Badge, FINDINGS, OutcomeBanner } from "../components/badges";
import { Hash } from "../components/Fingerprint";
import { Alert, Button, Card, Field, PageHeader, Select, cx } from "../components/ui";
import { api } from "../lib/api";
import { errMsg, fmtBytes, fmtDate } from "../lib/format";
import type { Evidence, Paginated, VerificationResult } from "../lib/types";

const outcomeSchema = z.enum(["INTEGRITY_CONFIRMED", "INTEGRITY_COMPROMISED", "EVIDENCE_NOT_FOUND", "REGISTRY_UNAVAILABLE", "VERIFICATION_INCOMPLETE"]);

async function browserSha256(file: File): Promise<string | null> {
  try {
    if (!globalThis.crypto?.subtle) return null;
    const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
    return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch { return null; }
}

function CheckRow({ label, value, tone }: { label: string; value: string; tone: "ok" | "bad" | "warn" | "neutral" }) {
  return <tr className="rowline"><td className="td text-mute">{label}</td><td className="td"><Badge tone={tone}>{value}</Badge></td></tr>;
}

export default function Verify() {
  const [params] = useSearchParams();
  const list = useQuery({ queryKey: ["evidence", "for-verify"], queryFn: () => api.get<Paginated<Evidence>>("/evidence", { page_size: 100 }) });
  const [evidenceId, setEvidenceId] = useState(params.get("evidence") ?? "");
  const [versionId, setVersionId] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<string | null>(null);
  const [drag, setDrag] = useState(false);
  const [localError, setLocalError] = useState("");
  const selected = list.data?.items.find((e) => e.id === evidenceId);

  useEffect(() => {
    let alive = true;
    setPreview(null);
    if (file) void browserSha256(file).then((h) => { if (alive) setPreview(h); });
    return () => { alive = false; };
  }, [file]);

  const verify = useMutation({
    mutationFn: async () => {
      const form = new FormData();
      form.append("file", file as File);
      form.append("evidence_id", evidenceId);
      if (versionId) form.append("version_id", versionId);
      const r = await api.upload<VerificationResult>("/verification", form);
      if (!outcomeSchema.safeParse(r.outcome).success) throw new Error("The server returned an unrecognised verification result.");
      return r;
    },
  });
  const run = () => {
    if (!evidenceId) { setLocalError("Choose the evidence to verify against."); return; }
    if (!file) { setLocalError("Choose the document you want to check."); return; }
    setLocalError("");
    verify.mutate();
  };
  const r = verify.data;
  return (
    <>
      <PageHeader eyebrow="Document comparison / server + Registry read-back" title="Verify a document" subtitle="The selected file is sent to TRUSTMESH (25 MB maximum) and streamed through SHA-256, then compared with the stored version and exact Registry read-back. It is not copied into evidence storage. A browser hash is only a local preview; this page uses the TRUSTMESH server and is not the offline auditor." />
      <div className="verification-lab grid gap-6 lg:grid-cols-5">
        <Card title="01 · Supply the copy" className="lg:col-span-2">
          <div className="space-y-4">
            {list.isError && <Alert kind="error">{errMsg(list.error)}</Alert>}
            <Field label="Evidence" htmlFor="v-evidence">
              <Select id="v-evidence" value={evidenceId} onChange={(e) => { setEvidenceId(e.target.value); setVersionId(""); }}>
                <option value="">— select —</option>
                {(list.data?.items ?? []).map((e) => <option key={e.id} value={e.id}>{e.incident_reference} · {e.title}</option>)}
              </Select>
            </Field>
            {selected && selected.versions.length > 1 && (
              <Field label="Version" htmlFor="v-version" hint="Defaults to the latest version.">
                <Select id="v-version" value={versionId} onChange={(e) => setVersionId(e.target.value)}><option value="">Latest (v{selected.versions[selected.versions.length - 1].version_number})</option>
                  {selected.versions.map((v) => <option key={v.id} value={v.id}>v{v.version_number} · {v.original_filename}</option>)}</Select>
              </Field>
            )}
            <div role="group" aria-label="Document to verify" onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)}
              onDrop={(e) => { e.preventDefault(); setDrag(false); const f = e.dataTransfer.files?.[0]; if (f) setFile(f); }}
              className={cx("rounded-lg border-2 border-dashed p-5 text-center text-sm focus-within:outline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-brand-700", drag ? "border-brand-600 bg-brand-50" : "border-paper-edge bg-paper")}>
              <label htmlFor="v-file" className="cursor-pointer font-medium text-brand-700 underline">Choose a file</label> <span className="text-mute">or drop it here</span>
              <input id="v-file" type="file" className="sr-only" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
              {file && <p className="mt-3 break-all text-ink-800">{file.name} <span className="text-mute">· {fmtBytes(file.size)}</span></p>}
            </div>
            {file && <p className="text-xs text-mute">Hash computed in your browser: {preview ? <Hash value={preview} /> : "not available in this context (the server computes the authoritative hash)"}</p>}
            {localError && <Alert kind="error">{localError}</Alert>}
            <Button className="w-full" loading={verify.isPending} onClick={run}>Run verification</Button>
          </div>
        </Card>
        <div className="space-y-4 lg:col-span-3">
          {verify.isError && <Alert kind="error">{errMsg(verify.error)}</Alert>}
          {!r && !verify.isPending && <Card title="02 · Verification result"><p className="text-sm leading-6 text-mute">A result appears after the server checks the file. Possible outcomes are explicit: integrity confirmed, compromised, not found, Registry unavailable, or incomplete. An unavailable service is never counted as a pass.</p></Card>}
          {r && (
            <>
              <OutcomeBanner outcome={r.outcome} />
              {r.findings.length > 0 && <Card title="Findings"><ul className="list-disc space-y-1 pl-5 text-sm">{r.findings.map((f) => <li key={f}>{FINDINGS[f] ?? f}</li>)}</ul></Card>}
              {r.evidence && (
                <Card title="Checks">
                  <table><tbody>
                    <CheckRow label="Document vs. hash recorded on this platform" value={r.local_check} tone={r.local_check === "match" ? "ok" : "bad"} />
                    <CheckRow label="Document vs. hash returned by the registry" value={r.registry_check.replace(/_/g, " ")} tone={r.registry_check === "match" ? "ok" : r.registry_check === "mismatch" ? "bad" : "warn"} />
                    <CheckRow label="TAR payload vs. Registry checksum" value={r.registry_payload_check.replace(/_/g, " ")} tone={r.registry_payload_check === "match" ? "ok" : r.registry_payload_check === "mismatch" ? "bad" : "warn"} />
                    <CheckRow label="Registry checksum vs. blockchain contract" value={r.blockchain_check.replace(/_/g, " ")} tone={r.blockchain_check === "match" ? "ok" : r.blockchain_check === "mismatch" ? "bad" : "warn"} />
                    <CheckRow label="History hash chain" value={r.history_integrity} tone={r.history_integrity === "ok" ? "ok" : "bad"} />
                  </tbody></table>
                  <dl className="mt-4 space-y-2 text-sm">
                    <div><dt className="text-xs text-mute">Hash of the document you uploaded</dt><dd><Hash value={r.computed_sha256} full /></dd></div>
                    <div><dt className="text-xs text-mute">Hash recorded for v{r.evidence.version_number}</dt><dd><Hash value={r.recorded_sha256} full /></dd></div>
                    {r.registry_payload_sha256 && <div><dt className="text-xs text-mute">SHA-256 of canonical TAR payload (JCS)</dt><dd><Hash value={r.registry_payload_sha256} full /></dd></div>}
                    {r.registry_checksum && <div><dt className="text-xs text-mute">Checksum returned by Compellio (TAR v{r.tar_version ?? "?"})</dt><dd className="break-all font-mono text-xs">{r.registry_checksum}</dd></div>}
                    {r.blockchain_checksum && <div><dt className="text-xs text-mute">Checksum read from the TAR contract</dt><dd className="break-all font-mono text-xs">{r.blockchain_checksum}</dd></div>}
                    {r.registry && <div><dt className="text-xs text-mute">Registry reference</dt><dd className="break-all font-mono text-xs">{r.registry.external_id ?? "none yet"} {r.registry.registry_endpoint && <span className="text-mute">@ {r.registry.registry_endpoint}</span>}</dd></div>}
                    <div><dt className="text-xs text-mute">Evidence</dt><dd><Link className="text-brand-700 underline" to={`/incidents/${r.evidence.incident_id}`}>{r.evidence.incident_reference}</Link> · {r.evidence.title}</dd></div>
                    <div><dt className="text-xs text-mute">Checked</dt><dd>{fmtDate(r.verified_at)} · recorded on the incident timeline</dd></div>
                  </dl>
                </Card>
              )}
            </>
          )}
        </div>
      </div>
    </>
  );
}
