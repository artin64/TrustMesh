import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Hash } from "../components/Fingerprint";
import { Alert, Button, Empty, PageHeader, Pagination, QueryState } from "../components/ui";
import { api } from "../lib/api";
import { errMsg, fmtDate, humanize, str } from "../lib/format";
import type { AuditEntry, ChainStatus, Paginated } from "../lib/types";
import { ChainBanner } from "./IncidentDetails";

export default function AuditTimeline() {
  const [page, setPage] = useState(1);
  const logs = useQuery({ queryKey: ["audit", page], queryFn: () => api.get<Paginated<AuditEntry>>("/audit/logs", { page, page_size: 25 }), placeholderData: (prev) => prev });
  const [chain, setChain] = useState<ChainStatus | null>(null);
  const verify = useMutation({ mutationFn: () => api.get<ChainStatus>("/audit/verify"), onSuccess: setChain });
  return (
    <>
      <PageHeader title="Audit timeline" subtitle="Security and administrative actions of your organization, newest first. Each entry carries the hash of the previous one, so edits or removals are detectable. Hash chaining detects tampering; it does not make the database physically immutable."
        actions={<Button loading={verify.isPending} onClick={() => verify.mutate()}>Verify chain integrity</Button>} />
      {verify.isError && <Alert kind="error" className="mb-4">{errMsg(verify.error)}</Alert>}
      {chain && <ChainBanner chain={chain} />}
      <QueryState query={logs} emptyWhen={(d) => d.items.length === 0} empty={<Empty title="No audit entries yet" />}>
        {(d) => (
          <>
            <ol className="relative ml-3 border-l-2 border-paper-edge">
              {d.items.map((e) => (
                <li key={e.id} className="relative mb-4 ml-6">
                  <span className="absolute -left-[2.15rem] top-2 flex h-6 min-w-[1.5rem] items-center justify-center rounded-full border-2 border-brand-600 bg-white px-1 text-[12px] font-bold text-brand-700">{e.seq}</span>
                  <div className="rounded-lg border border-paper-edge bg-white p-3 text-sm">
                    <div className="flex flex-wrap items-center justify-between gap-2"><p className="font-semibold">{humanize(e.event_type)}</p><time className="text-xs text-mute" dateTime={e.created_at}>{fmtDate(e.created_at)}</time></div>
                    <p className="text-xs text-mute">{e.actor_name ?? "System"} · {e.object_type}{e.object_id ? ` ${e.object_id.slice(0, 8)}…` : ""}</p>
                    {Object.keys(e.payload).length > 0 && <p className="mt-1 break-words font-mono text-xs text-mute">{Object.entries(e.payload).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : str(v)}`).join("  ")}</p>}
                    <div className="mt-2 flex flex-wrap gap-x-5 text-[11px] text-mute"><span>prev <Hash value={e.prev_hash} /></span><span>this <Hash value={e.event_hash} /></span></div>
                  </div>
                </li>
              ))}
            </ol>
            <Pagination page={d.page} pageSize={d.page_size} total={d.total} onPage={setPage} />
          </>
        )}
      </QueryState>
    </>
  );
}
