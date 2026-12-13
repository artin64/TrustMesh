import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Hash } from "../components/Fingerprint";
import { SeverityBadge } from "../components/badges";
import { Alert, Button, Card, Empty, PageHeader, Pagination, QueryState, Textarea } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg, fmtDate } from "../lib/format";
import type { Ack, Paginated, PendingAcks } from "../lib/types";
import { AckCard } from "./IncidentDetails";

function Respond({ body, label, onDone }: { body: Record<string, unknown>; label: string; onDone: () => void }) {
  const [rejecting, setRejecting] = useState(false);
  const [comment, setComment] = useState("");
  const [localError, setLocalError] = useState("");
  const { incident_id, ...target } = body;
  const send = useMutation({ mutationFn: (v: { action: string; comment: string }) => api.post<Ack>(`/incidents/${String(incident_id)}/acknowledgments`, { ...v, ...target }), onSuccess: onDone });
  return (
    <div className="mt-3 space-y-2">
      {send.isError && <Alert kind="error">{errMsg(send.error)}</Alert>}
      {rejecting ? (
        <div className="space-y-2">
          <Textarea aria-label="Reason for rejecting" value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Why is receipt rejected?" className="min-h-[64px]" />
          {localError && <p role="alert" className="text-xs text-bad">{localError}</p>}
          <div className="flex gap-2"><Button variant="danger" loading={send.isPending} onClick={() => { if (!comment.trim()) { setLocalError("A reason is required."); return; } send.mutate({ action: "rejected", comment }); }}>Confirm rejection</Button>
            <Button variant="secondary" onClick={() => setRejecting(false)}>Cancel</Button></div>
        </div>
      ) : (
        <div className="flex flex-wrap gap-2"><Button loading={send.isPending} onClick={() => send.mutate({ action: "acknowledged", comment: "" })}>{label}</Button>
          <Button variant="secondary" onClick={() => setRejecting(true)}>Reject receipt…</Button></div>
      )}
    </div>
  );
}

export default function Acknowledgments() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [page, setPage] = useState(1);
  const pending = useQuery({ queryKey: ["acks-pending"], queryFn: () => api.get<PendingAcks>("/acknowledgments/pending") });
  const history = useQuery({ queryKey: ["acks-history", page], queryFn: () => api.get<Paginated<Ack>>("/acknowledgments", { page, page_size: 10 }), placeholderData: (prev) => prev });
  const done = () => { for (const k of ["acks-pending", "acks-history", "dashboard", "incident", "incidents", "timeline", "incident-acks"]) void qc.invalidateQueries({ queryKey: [k] }); };
  const canAct = can("ack:create");
  return (
    <>
      <PageHeader title="Acknowledgments" subtitle="Confirm or reject receipt of incident notifications and evidence sent to your organization. Each response is a new, permanent event. An acknowledgment confirms receipt, never that the content is authentic." />
      <div className="space-y-8">
        <section aria-labelledby="pending-h">
          <h2 id="pending-h" className="mb-3 text-sm font-semibold uppercase tracking-wide text-mute">Waiting for your response</h2>
          <QueryState query={pending} emptyWhen={(d) => d.incidents.length === 0 && d.evidence.length === 0} empty={<Empty title="Nothing is waiting" hint="Incidents and evidence sent to you will appear here until you respond." />}>
            {(d) => (
              <div className="space-y-4">
                {d.incidents.map((i) => (
                  <Card key={i.id} title={<span className="flex flex-wrap items-center gap-2"><Link className="font-mono text-xs text-brand-700 hover:underline" to={`/incidents/${i.id}`}>{i.reference}</Link>{i.title}<SeverityBadge severity={i.severity} /></span>}>
                    <p className="text-sm text-mute">Incident notification from {i.reporting_organization} · {fmtDate(i.notified_at)}</p>
                    {canAct && <Respond body={{ incident_id: i.id }} label="Acknowledge notification" onDone={done} />}
                  </Card>
                ))}
                {d.evidence.map((e) => (
                  <Card key={e.version_id} title={<span className="flex flex-wrap items-center gap-2"><Link className="font-mono text-xs text-brand-700 hover:underline" to={`/incidents/${e.incident.id}`}>{e.incident.reference}</Link>Evidence: {e.evidence_title} · v{e.version_number}</span>}>
                    <p className="break-all text-sm text-mute">{e.filename}</p>
                    <p className="mt-1 text-xs text-mute">SHA-256 <Hash value={e.sha256} /></p>
                    {canAct && <Respond body={{ incident_id: e.incident.id, evidence_version_id: e.version_id }} label="Acknowledge receipt of this version" onDone={done} />}
                  </Card>
                ))}
              </div>
            )}
          </QueryState>
        </section>
        <section aria-labelledby="hist-h">
          <h2 id="hist-h" className="mb-3 text-sm font-semibold uppercase tracking-wide text-mute">History</h2>
          <QueryState query={history} emptyWhen={(d) => d.items.length === 0} empty={<Empty title="No acknowledgments recorded yet" />}>
            {(d) => (<><ul className="space-y-3">{d.items.map((a) => <AckCard key={a.id} ack={a} />)}</ul><Pagination page={d.page} pageSize={d.page_size} total={d.total} onPage={setPage} /></>)}
          </QueryState>
        </section>
      </div>
    </>
  );
}
