import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FormEvent, ReactNode, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Badge, RegistryBadge, SeverityBadge, StatusBadge } from "../components/badges";
import { Hash } from "../components/Fingerprint";
import { IncidentForm, IncidentFormValue } from "../components/IncidentForm";
import { Alert, Button, Card, Empty, Field, Input, PageHeader, QueryState, Select, TableWrap, Textarea, cx } from "../components/ui";
import { api, downloadUrl } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg, fmtBytes, fmtDate, humanize, str } from "../lib/format";
import type { Ack, ChainStatus, Evidence, Incident, Paginated, Timeline } from "../lib/types";

type Tab = "overview" | "evidence" | "acks" | "timeline";
const HEX64 = /^[0-9a-f]{64}$/;

function useRefreshIncident(id: string) {
  const qc = useQueryClient();
  return () => {
    for (const key of ["incident", "incidents", "timeline", "incident-evidence", "incident-acks", "dashboard", "evidence", "acks-pending"]) {
      void qc.invalidateQueries({ queryKey: [key] });
    }
    void id;
  };
}

export default function IncidentDetails() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const refresh = useRefreshIncident(id);
  const [tab, setTab] = useState<Tab>("overview");
  const [editing, setEditing] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const q = useQuery({ queryKey: ["incident", id], queryFn: () => api.get<Incident>(`/incidents/${id}`) });
  const report = useMutation({ mutationFn: () => api.post<Incident>(`/incidents/${id}/report`), onSuccess: () => { setConfirming(false); refresh(); } });
  const transition = useMutation({ mutationFn: (to_status: string) => api.post<Incident>(`/incidents/${id}/transition`, { to_status }), onSuccess: refresh });
  const update = useMutation({ mutationFn: (v: IncidentFormValue) => api.patch<Incident>(`/incidents/${id}`, v), onSuccess: () => { setEditing(false); refresh(); } });

  return (
    <QueryState query={q}>
      {(inc) => (
        <>
          <PageHeader title={inc.title}
            subtitle={<span className="flex flex-wrap items-center gap-2"><span className="font-mono text-xs">{inc.reference}</span><SeverityBadge severity={inc.severity} /><StatusBadge status={inc.status} />
              <span>{inc.side === "reporter" ? `Notifying ${inc.notified_organization?.name ?? "— (not selected)"}` : `Reported by ${inc.reporting_organization.name}`}</span></span>}
            actions={
              <>
                {inc.can_edit && can("incident:write") && <Button variant="secondary" onClick={() => setEditing((v) => !v)}>{editing ? "Cancel edit" : "Edit draft"}</Button>}
                {inc.can_report && can("incident:transition") && !confirming && <Button onClick={() => setConfirming(true)}>Report &amp; notify</Button>}
                {can("incident:transition") && inc.allowed_transitions.map((t) => (
                  <Button key={t} variant={t === "closed" ? "danger" : "secondary"} loading={transition.isPending && transition.variables === t} onClick={() => transition.mutate(t)}>
                    {t === "closed" ? "Close incident" : `Mark ${humanize(t).toLowerCase()}`}
                  </Button>
                ))}
              </>
            } />
          {confirming && (
            <Alert kind="warn" className="mb-4">
              <p className="font-medium">Send this incident to {inc.notified_organization?.name}?</p>
              <p className="mt-1">Reporting records the event in the hash-chained history and anchors it in the registry. Evidence you shared becomes visible to them; private evidence stays private.</p>
              <div className="mt-3 flex gap-2"><Button loading={report.isPending} onClick={() => report.mutate()}>Confirm report</Button><Button variant="secondary" onClick={() => setConfirming(false)}>Cancel</Button></div>
            </Alert>
          )}
          {report.isError && <Alert kind="error" className="mb-4">{errMsg(report.error)}</Alert>}
          {transition.isError && <Alert kind="error" className="mb-4">{errMsg(transition.error)}</Alert>}
          {editing && inc.can_edit && (
            <Card title="Edit draft" className="mb-6">
              <IncidentForm initial={{ title: inc.title, description: inc.description, severity: inc.severity, notified_organization_id: inc.notified_organization?.id ?? null }}
                recipientName={inc.notified_organization?.name} submitLabel="Save changes" pending={update.isPending} error={update.isError ? errMsg(update.error) : undefined}
                onSubmit={(v) => update.mutate(v)} onCancel={() => setEditing(false)} />
            </Card>
          )}
          <div role="tablist" aria-label="Incident sections" className="mb-5 flex gap-1 overflow-x-auto border-b border-paper-edge">
            {([["overview", "Overview"], ["evidence", `Evidence${inc.stats ? ` (${inc.stats.evidence})` : ""}`], ["acks", `Acknowledgments${inc.stats ? ` (${inc.stats.acknowledgments})` : ""}`], ["timeline", "Timeline"]] as [Tab, string][]).map(([t, label]) => (
              <button key={t} role="tab" aria-selected={tab === t} type="button" onClick={() => setTab(t)}
                className={cx("-mb-px whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-medium", tab === t ? "border-brand-600 text-brand-700" : "border-transparent text-mute hover:text-ink-900")}>{label}</button>
            ))}
          </div>
          {tab === "overview" && <Overview inc={inc} />}
          {tab === "evidence" && <EvidenceTab incident={inc} />}
          {tab === "acks" && <AcksTab incident={inc} />}
          {tab === "timeline" && <TimelineTab incident={inc} />}
        </>
      )}
    </QueryState>
  );
}

function Overview({ inc }: { inc: Incident }) {
  const rows: [string, ReactNode][] = [
    ["Reporting organization", inc.reporting_organization.name], ["Notified organization", inc.notified_organization?.name ?? "—"],
    ["Created", fmtDate(inc.created_at)], ["Reported", fmtDate(inc.reported_at)], ["Notified", fmtDate(inc.notified_at)],
    ["Acknowledged", fmtDate(inc.acknowledged_at)], ["Resolved", fmtDate(inc.resolved_at)], ["Closed", fmtDate(inc.closed_at)],
  ];
  return (
    <div className="grid gap-6 lg:grid-cols-3">
      <Card title="Description" className="lg:col-span-2">{inc.description ? <p className="whitespace-pre-wrap text-sm leading-relaxed">{inc.description}</p> : <p className="text-sm text-mute">No description.</p>}</Card>
      <Card title="Details"><dl className="space-y-2 text-sm">{rows.map(([k, v]) => <div key={k} className="flex justify-between gap-4"><dt className="text-mute">{k}</dt><dd className="text-right">{v}</dd></div>)}</dl></Card>
    </div>
  );
}

function EvidenceTab({ incident }: { incident: Incident }) {
  const { can } = useAuth();
  const refresh = useRefreshIncident(incident.id);
  const list = useQuery({ queryKey: ["incident-evidence", incident.id], queryFn: () => api.get<{ items: Evidence[] }>(`/incidents/${incident.id}/evidence`) });
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [versionOf, setVersionOf] = useState("");
  const [inputKey, setInputKey] = useState(0);
  const [localError, setLocalError] = useState("");
  const upload = useMutation({
    mutationFn: () => {
      const form = new FormData();
      form.append("file", file as File);
      form.append("title", title.trim());
      form.append("description", description);
      if (versionOf) form.append("evidence_id", versionOf);
      return api.upload<Evidence>(`/incidents/${incident.id}/evidence`, form);
    },
    onSuccess: () => { setFile(null); setTitle(""); setDescription(""); setVersionOf(""); setInputKey((k) => k + 1); refresh(); },
  });
  const share = useMutation({ mutationFn: (id: string) => api.post<Evidence>(`/evidence/${id}/share`), onSuccess: refresh });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!file) { setLocalError("Choose a file."); return; }
    if (title.trim().length < 3) { setLocalError("Give the evidence a title of at least 3 characters."); return; }
    setLocalError("");
    upload.mutate();
  };
  const mine = (list.data?.items ?? []).filter((e) => e.is_owner);
  return (
    <div className="space-y-6">
      {can("evidence:upload") && incident.status !== "closed" && (
        <Card title="Add evidence">
          <form onSubmit={submit} className="space-y-4" noValidate>
            {(localError || upload.isError) && <Alert kind="error">{localError || errMsg(upload.error)}</Alert>}
            {upload.isSuccess && <Alert kind="success">Evidence stored. Its SHA-256 was computed on the original bytes and registration was queued.</Alert>}
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="File" htmlFor="ev-file" hint="PDF, images, text/log/CSV/JSON/e-mail, Office documents, PCAP. The type is detected from the content.">
                <Input key={inputKey} id="ev-file" type="file" onChange={(e) => { const f = e.target.files?.[0] ?? null; setFile(f); if (f && !title) setTitle(f.name.replace(/\.[^.]+$/, "")); }} />
              </Field>
              <Field label="Title" htmlFor="ev-title"><Input id="ev-title" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} /></Field>
            </div>
            <Field label="Description (optional)" htmlFor="ev-desc"><Textarea id="ev-desc" value={description} onChange={(e) => setDescription(e.target.value)} className="min-h-[64px]" /></Field>
            {mine.length > 0 && (
              <Field label="Upload as a new version of" htmlFor="ev-version" hint="Earlier versions are never overwritten.">
                <Select id="ev-version" value={versionOf} onChange={(e) => setVersionOf(e.target.value)}><option value="">— a new evidence item —</option>
                  {mine.map((e) => <option key={e.id} value={e.id}>{e.title}</option>)}</Select>
              </Field>
            )}
            <Button type="submit" loading={upload.isPending}>Upload and hash</Button>
          </form>
        </Card>
      )}
      <QueryState query={list} emptyWhen={(d) => d.items.length === 0} empty={<Empty title="No evidence yet" hint="Uploaded documents are hashed with SHA-256 and registered." />}>
        {(d) => (
          <div className="space-y-5">
            {share.isError && <Alert kind="error">{errMsg(share.error)}</Alert>}
            {d.items.map((ev) => (
              <Card key={ev.id} title={<span className="flex flex-wrap items-center gap-2">{ev.title}<Badge tone={ev.visibility === "shared" ? "brand" : "neutral"}>{ev.visibility}</Badge><span className="text-xs font-normal text-mute">{ev.owner_organization.name}</span></span>}
                actions={<span className="flex gap-2">
                  {ev.is_owner && ev.visibility === "private" && can("evidence:share") && incident.notified_organization && incident.status !== "closed" &&
                    <Button variant="secondary" loading={share.isPending && share.variables === ev.id} onClick={() => share.mutate(ev.id)}>Share with {incident.notified_organization.name}</Button>}
                  <Link to={`/verify?evidence=${ev.id}`}><Button variant="secondary">Verify a copy</Button></Link></span>}>
                {ev.description && <p className="mb-3 text-sm text-mute">{ev.description}</p>}
                <TableWrap>
                  <table>
                    <thead><tr><th className="th">Ver.</th><th className="th">File</th><th className="th">SHA-256</th><th className="th">Registry</th><th className="th" /></tr></thead>
                    <tbody>
                      {ev.versions.map((v) => (
                        <tr key={v.id} className="rowline">
                          <td className="td">v{v.version_number}</td>
                          <td className="td"><span className="break-all">{v.original_filename}</span><br /><span className="text-xs text-mute">{fmtBytes(v.size_bytes)} · {v.detected_kind} · {fmtDate(v.created_at)}</span></td>
                          <td className="td"><Hash value={v.sha256} /></td>
                          <td className="td"><RegistryBadge status={v.registry?.status} />{v.registry?.external_id && <div className="mt-1 max-w-[14rem] break-all font-mono text-[11px] text-mute" title="Registry identifier">{v.registry.external_id}</div>}</td>
                          <td className="td text-right">{can("evidence:download") && <a className="text-sm text-brand-700 underline" href={downloadUrl(ev.id, v.id)}>Download</a>}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </TableWrap>
              </Card>
            ))}
          </div>
        )}
      </QueryState>
    </div>
  );
}

const ACK_TONE = { acknowledged: "ok", rejected: "bad", commented: "neutral" } as const;

function AcksTab({ incident }: { incident: Incident }) {
  const { can } = useAuth();
  const refresh = useRefreshIncident(incident.id);
  const acks = useQuery({ queryKey: ["incident-acks", incident.id], queryFn: () => api.get<Paginated<Ack>>("/acknowledgments", { incident_id: incident.id, page_size: 100 }) });
  const evidence = useQuery({ queryKey: ["incident-evidence", incident.id], queryFn: () => api.get<{ items: Evidence[] }>(`/incidents/${incident.id}/evidence`) });
  const [action, setAction] = useState<"acknowledged" | "rejected" | "commented">("acknowledged");
  const [comment, setComment] = useState("");
  const [evidenceId, setEvidenceId] = useState("");
  const [localError, setLocalError] = useState("");
  const send = useMutation({
    mutationFn: () => api.post<Ack>(`/incidents/${incident.id}/acknowledgments`, { action, comment, evidence_id: evidenceId || undefined }),
    onSuccess: () => { setComment(""); setEvidenceId(""); refresh(); },
  });
  const canAct = incident.side === "recipient" && can("ack:create") && incident.status !== "closed";
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (action !== "acknowledged" && !comment.trim()) { setLocalError("A comment is required for this action."); return; }
    setLocalError("");
    send.mutate();
  };
  return (
    <div className="space-y-6">
      {canAct && (
        <Card title="Respond to this incident">
          <form onSubmit={submit} className="space-y-4" noValidate>
            <Alert kind="info">An acknowledgment confirms <strong>receipt</strong> only. It does not state that the content is authentic or correct.</Alert>
            {(localError || send.isError) && <Alert kind="error">{localError || errMsg(send.error)}</Alert>}
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Action" htmlFor="ack-action"><Select id="ack-action" value={action} onChange={(e) => setAction(e.target.value as typeof action)}>
                <option value="acknowledged">Acknowledge receipt</option><option value="rejected">Reject receipt</option><option value="commented">Comment only</option></Select></Field>
              <Field label="Applies to" htmlFor="ack-ev"><Select id="ack-ev" value={evidenceId} onChange={(e) => setEvidenceId(e.target.value)}><option value="">The incident notification</option>
                {(evidence.data?.items ?? []).filter((e) => !e.is_owner).map((e) => <option key={e.id} value={e.id}>Evidence: {e.title} (latest version)</option>)}</Select></Field>
            </div>
            <Field label="Comment" htmlFor="ack-comment"><Textarea id="ack-comment" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={2000} /></Field>
            <Button type="submit" loading={send.isPending}>Record as a new event</Button>
          </form>
        </Card>
      )}
      <QueryState query={acks} emptyWhen={(d) => d.items.length === 0} empty={<Empty title="No acknowledgments yet" />}>
        {(d) => <ul className="space-y-3">{d.items.map((a) => <AckCard key={a.id} ack={a} />)}</ul>}
      </QueryState>
    </div>
  );
}

export function AckCard({ ack: a }: { ack: Ack }) {
  return (
    <li className="rounded-lg border border-paper-edge bg-white p-4 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-2"><Badge tone={ACK_TONE[a.action]}>{humanize(a.action)}</Badge><strong>{a.organization.name}</strong><span className="text-mute">· {a.user.name}</span>
          {a.incident_reference && <Link className="font-mono text-xs text-brand-700 hover:underline" to={`/incidents/${a.incident_id}`}>{a.incident_reference}</Link>}</span>
        <time className="text-xs text-mute" dateTime={a.created_at}>{fmtDate(a.created_at)}</time>
      </div>
      {a.evidence && <p className="mt-2 text-mute">Evidence: {a.evidence.title}{a.evidence.version_number ? ` · v${a.evidence.version_number}` : ""}</p>}
      {a.comment && <p className="mt-2 whitespace-pre-wrap">{a.comment}</p>}
      <dl className="mt-3 grid gap-x-6 gap-y-1 text-xs text-mute sm:grid-cols-3">
        <div><dt>Evidence SHA-256</dt><dd><Hash value={a.cryptographic_reference.evidence_sha256} /></dd></div>
        <div><dt>Referenced event</dt><dd><Hash value={a.cryptographic_reference.referenced_event_hash} /></dd></div>
        <div><dt>This acknowledgment's event</dt><dd><Hash value={a.cryptographic_reference.event_hash} /></dd></div>
      </dl>
    </li>
  );
}

export function ChainBanner({ chain, note }: { chain: ChainStatus; note?: string }) {
  return chain.ok ? (
    <Alert kind="success" className="mb-4"><strong>Hash chain intact</strong> · {chain.checked} event{chain.checked === 1 ? "" : "s"} recomputed{chain.anchors_used ? ` · ${chain.anchors_used} registry anchor(s) matched` : ""}. {note}</Alert>
  ) : (
    <Alert kind="error" className="mb-4"><strong>Hash chain broken</strong> at event #{chain.error_seq} ({chain.error_code?.replace(/_/g, " ")}). The recorded history was changed, removed or is incomplete. {note}</Alert>
  );
}

function PayloadView({ payload }: { payload: Record<string, unknown> }) {
  const entries = Object.entries(payload).filter(([, v]) => v !== null && v !== "");
  if (!entries.length) return null;
  return (
    <dl className="mt-2 space-y-0.5 text-xs">
      {entries.slice(0, 8).map(([k, v]) => (
        <div key={k} className="flex flex-wrap gap-x-2"><dt className="text-mute">{humanize(k)}:</dt>
          <dd className="min-w-0">{typeof v === "string" && HEX64.test(v) ? <Hash value={v} /> : <span className="break-words font-mono">{typeof v === "object" ? JSON.stringify(v) : str(v)}</span>}</dd></div>
      ))}
    </dl>
  );
}

function TimelineTab({ incident }: { incident: Incident }) {
  const tl = useQuery({ queryKey: ["timeline", incident.id], queryFn: () => api.get<Timeline>(`/incidents/${incident.id}/timeline`) });
  const [result, setResult] = useState<ChainStatus | null>(null);
  const verify = useMutation({ mutationFn: (deep: boolean) => api.get<ChainStatus>(`/incidents/${incident.id}/verify-chain`, { deep }), onSuccess: setResult });
  return (
    <QueryState query={tl}>
      {(t) => (
        <div>
          <ChainBanner chain={result ?? t.chain} note={result?.anchors_source === "unavailable" ? "Registry anchors could not be read, so tail truncation could not be ruled out." : undefined} />
          <div className="mb-5 flex flex-wrap items-center gap-3">
            <Button variant="secondary" loading={verify.isPending && verify.variables === false} onClick={() => verify.mutate(false)}>Recompute chain</Button>
            <Button variant="secondary" loading={verify.isPending && verify.variables === true} onClick={() => verify.mutate(true)}>Check against registry anchors</Button>
            {t.hidden_events > 0 && <span className="text-xs text-mute">{t.hidden_events} event(s) private to the other organization are hidden from this view but are part of the verified chain.</span>}
          </div>
          {verify.isError && <Alert kind="error" className="mb-4">{errMsg(verify.error)}</Alert>}
          <ol className="relative ml-3 border-l-2 border-paper-edge">
            {t.events.map((e) => (
              <li key={e.id} className="relative mb-5 ml-6">
                <span className="absolute -left-[2.15rem] top-1 flex h-6 w-6 items-center justify-center rounded-full border-2 border-brand-600 bg-white text-[12px] font-bold text-brand-700">{e.seq}</span>
                <div className="rounded-lg border border-paper-edge bg-white p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2"><p className="text-sm font-semibold">{humanize(e.event_type)}</p><time className="text-xs text-mute" dateTime={e.created_at}>{fmtDate(e.created_at)}</time></div>
                  <p className="text-xs text-mute">{e.actor_name ?? "System"}{e.organization_name ? ` · ${e.organization_name}` : ""}</p>
                  <PayloadView payload={e.payload} />
                  <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 border-t border-paper-edge pt-2 text-[11px] text-mute"><span>prev <Hash value={e.prev_hash} /></span><span>this <Hash value={e.event_hash} /></span></div>
                </div>
              </li>
            ))}
          </ol>
        </div>
      )}
    </QueryState>
  );
}
