import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { SeverityBadge, StatusBadge } from "../components/badges";
import { IncidentForm } from "../components/IncidentForm";
import { Button, Card, Empty, Input, PageHeader, Pagination, QueryState, Select, TableWrap } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg, fmtDate } from "../lib/format";
import type { Incident, Paginated } from "../lib/types";

export default function Incidents() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  const role = params.get("role") ?? "";
  const status = params.get("status") ?? "";
  const search = params.get("q") ?? "";
  const page = Number(params.get("page") ?? "1") || 1;
  const set = (patch: Record<string, string>) => {
    const next = new URLSearchParams(params);
    Object.entries(patch).forEach(([k, v]) => (v ? next.set(k, v) : next.delete(k)));
    if (!("page" in patch)) next.delete("page");
    setParams(next);
  };
  const list = useQuery({
    queryKey: ["incidents", role, status, search, page],
    queryFn: () => api.get<Paginated<Incident>>("/incidents", { role, status, q: search, page, page_size: 20 }),
    placeholderData: (prev) => prev,
  });
  const create = useMutation({
    mutationFn: (v: { title: string; description: string; severity: string; notified_organization_id: string | null }) => api.post<Incident>("/incidents", v),
    onSuccess: (inc) => { void qc.invalidateQueries({ queryKey: ["incidents"] }); navigate(`/incidents/${inc.id}`); },
  });
  return (
    <>
      <PageHeader title="Incidents" subtitle="Incidents you reported and incidents other organizations sent to you."
        actions={can("incident:write") && <Button onClick={() => setCreating((v) => !v)}>{creating ? "Close form" : "New incident"}</Button>} />
      {creating && (
        <Card title="New incident" className="mb-6">
          <IncidentForm submitLabel="Create draft" pending={create.isPending} error={create.isError ? errMsg(create.error) : undefined}
            onSubmit={(v) => create.mutate(v)} onCancel={() => setCreating(false)} />
        </Card>
      )}
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div role="tablist" aria-label="Direction" className="inline-flex rounded-md border border-paper-edge bg-white p-0.5 text-sm">
          {[["", "All"], ["reported", "Reported by us"], ["received", "Received"]].map(([v, label]) => (
            <button key={v} role="tab" aria-selected={role === v} type="button" onClick={() => set({ role: v })}
              className={`rounded px-3 py-1.5 ${role === v ? "bg-ink-900 text-white" : "text-ink-800 hover:bg-paper-deep"}`}>{label}</button>
          ))}
        </div>
        <Select aria-label="Status" className="w-44" value={status} onChange={(e) => set({ status: e.target.value })}>
          <option value="">Any status</option>
          {["draft", "reported", "notified", "acknowledged", "in_progress", "resolved", "closed"].map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
        </Select>
        <Input aria-label="Search" className="w-56" placeholder="Search title or reference" defaultValue={search} onKeyDown={(e) => { if (e.key === "Enter") set({ q: (e.target as HTMLInputElement).value }); }} />
      </div>
      <QueryState query={list} emptyWhen={(d) => d.items.length === 0}
        empty={<Empty title="No incidents match" hint="Create a draft, or adjust the filters." />}>
        {(d) => (
          <>
            <TableWrap>
              <table>
                <thead><tr><th className="th">Reference</th><th className="th">Title</th><th className="th">Severity</th><th className="th">Status</th><th className="th">Counterparty</th><th className="th">Created</th></tr></thead>
                <tbody>
                  {d.items.map((i) => (
                    <tr key={i.id} className="rowline hover:bg-paper">
                      <td className="td font-mono text-xs"><Link className="text-brand-700 hover:underline" to={`/incidents/${i.id}`}>{i.reference}</Link></td>
                      <td className="td font-medium">{i.title}</td>
                      <td className="td"><SeverityBadge severity={i.severity} /></td>
                      <td className="td"><StatusBadge status={i.status} /></td>
                      <td className="td text-mute">{i.side === "reporter" ? `→ ${i.notified_organization?.name ?? "not selected"}` : `← ${i.reporting_organization.name}`}</td>
                      <td className="td text-mute">{fmtDate(i.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
            <Pagination page={d.page} pageSize={d.page_size} total={d.total} onPage={(p) => set({ page: String(p) })} />
          </>
        )}
      </QueryState>
    </>
  );
}
