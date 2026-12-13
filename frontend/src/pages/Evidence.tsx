import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Badge, RegistryBadge } from "../components/badges";
import { Hash } from "../components/Fingerprint";
import { Button, Empty, Input, PageHeader, Pagination, QueryState, TableWrap } from "../components/ui";
import { api, downloadUrl } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtBytes, fmtDate } from "../lib/format";
import type { Evidence, Paginated } from "../lib/types";

export default function EvidencePage() {
  const { can } = useAuth();
  const [search, setSearch] = useState("");
  const [draft, setDraft] = useState("");
  const [page, setPage] = useState(1);
  const q = useQuery({ queryKey: ["evidence", search, page], queryFn: () => api.get<Paginated<Evidence>>("/evidence", { q: search, page, page_size: 20 }), placeholderData: (prev) => prev });
  return (
    <>
      <PageHeader title="Evidence" subtitle="Every document you own or that was shared with you, with the SHA-256 recorded at upload and its registry status. Upload evidence from an incident."
        actions={<Link to="/verify"><Button>Verify a document</Button></Link>} />
      <form className="mb-4 flex gap-2" onSubmit={(e) => { e.preventDefault(); setPage(1); setSearch(draft); }}>
        <Input aria-label="Search evidence" className="max-w-xs" placeholder="Search by title" value={draft} onChange={(e) => setDraft(e.target.value)} />
        <Button type="submit" variant="secondary">Search</Button>
      </form>
      <QueryState query={q} emptyWhen={(d) => d.items.length === 0} empty={<Empty title="No evidence found" hint="Open an incident and add evidence there." />}>
        {(d) => (
          <>
            <TableWrap>
              <table>
                <thead><tr><th className="th">Evidence</th><th className="th">Incident</th><th className="th">Latest version</th><th className="th">SHA-256</th><th className="th">Registry</th><th className="th" /></tr></thead>
                <tbody>
                  {d.items.map((e) => {
                    const v = e.latest_version;
                    return (
                      <tr key={e.id} className="rowline">
                        <td className="td"><p className="font-medium">{e.title}</p><p className="text-xs text-mute">{e.is_owner ? "Owned by you" : e.owner_organization.name} · <Badge tone={e.visibility === "shared" ? "brand" : "neutral"}>{e.visibility}</Badge></p></td>
                        <td className="td"><Link className="font-mono text-xs text-brand-700 hover:underline" to={`/incidents/${e.incident_id}`}>{e.incident_reference}</Link></td>
                        <td className="td">{v ? <><span className="break-all">v{v.version_number} · {v.original_filename}</span><p className="text-xs text-mute">{fmtBytes(v.size_bytes)} · {fmtDate(v.created_at)}</p></> : "—"}</td>
                        <td className="td">{v && <Hash value={v.sha256} />}</td>
                        <td className="td"><RegistryBadge status={v?.registry?.status} />{v?.registry?.readback_verified_at && <p className="mt-1 text-xs text-ok">read back {fmtDate(v.registry.readback_verified_at)}</p>}</td>
                        <td className="td text-right"><span className="flex justify-end gap-3 text-sm">
                          {v && can("evidence:download") && <a className="text-brand-700 underline" href={downloadUrl(e.id, v.id)}>Download</a>}
                          <Link className="text-brand-700 underline" to={`/verify?evidence=${e.id}`}>Verify</Link></span></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </TableWrap>
            <Pagination page={d.page} pageSize={d.page_size} total={d.total} onPage={setPage} />
          </>
        )}
      </QueryState>
    </>
  );
}
