import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Badge, RegistryBadge, Tone } from "../components/badges";
import { Alert, Button, Card, Empty, PageHeader, Pagination, QueryState, Select, TableWrap } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg, fmtDate, humanize } from "../lib/format";
import type { IntegrationStatus, Paginated, RegistryRecordOut, RegistryStatus } from "../lib/types";

const MODE: Record<IntegrationStatus["mode"], { tone: Tone; label: string }> = {
  not_configured: { tone: "warn", label: "Not configured" }, misconfigured: { tone: "bad", label: "Misconfigured" }, configured: { tone: "brand", label: "Configured" },
};
const PROBLEMS: Record<string, string> = {
  not_configured: "COMPELLIO_BASE_URL is not set.", base_url_missing: "COMPELLIO_BASE_URL is empty.", base_url_invalid: "The base URL is not a valid http(s) URL without credentials.",
  insecure_http_not_allowed: "Plain http is only allowed for localhost, or when COMPELLIO_ALLOW_INSECURE_HTTP=true.", create_path_invalid: "COMPELLIO_CREATE_PATH must start with “/”.",
  read_path_invalid: "COMPELLIO_READ_PATH_TEMPLATE must start with “/” and contain {tar_id} and {version}.",
  blockchain_rpc_missing: "COMPELLIO_BLOCKCHAIN_RPC_URL is not set. TAR checksums cannot be verified on-chain.",
  blockchain_rpc_invalid: "COMPELLIO_BLOCKCHAIN_RPC_URL is not a valid http(s) URL without credentials.",
  blockchain_rpc_insecure_http_not_allowed: "Plain HTTP for the blockchain RPC is allowed only for localhost or an explicitly enabled private development network.",
  api_key_header_missing: "An API key is set but COMPELLIO_API_KEY_HEADER is not. Copy the header name from the hosted Registry deployment documentation.",
  api_key_header_invalid: "COMPELLIO_API_KEY_HEADER is not a valid header name.", credential_format_invalid: "The API key or scheme contains line breaks.",
};

export default function Integration() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [filter, setFilter] = useState("");
  const [page, setPage] = useState(1);
  const status = useQuery({ queryKey: ["integration"], queryFn: () => api.get<IntegrationStatus>("/integration/status"), refetchInterval: 15_000 });
  const records = useQuery({ queryKey: ["registry-records", filter, page], queryFn: () => api.get<Paginated<RegistryRecordOut>>("/registry/records", { status: filter, page, page_size: 15 }), refetchInterval: 15_000, placeholderData: (prev) => prev });
  const retry = useMutation({ mutationFn: (id: string) => api.post(`/registry/records/${id}/retry`), onSuccess: () => { void qc.invalidateQueries({ queryKey: ["registry-records"] }); void qc.invalidateQueries({ queryKey: ["integration"] }); } });
  return (
    <>
      <PageHeader eyebrow="Compellio Registry / integration boundary" title="Registry connection" subtitle="A queued record is not an anchor. TRUSTMESH reports integrity only after it reads the exact TAR version and matches the Registry checksum against the contract on-chain." />
      <QueryState query={status}>
        {(s) => (
          <div className="mb-8 grid gap-6 lg:grid-cols-2">
            <Card title="Connection">
              <div className="space-y-3 text-sm">
                <p className="flex flex-wrap items-center gap-2"><Badge tone={MODE[s.mode].tone}>{MODE[s.mode].label}</Badge>
                  {s.mode === "configured" && (s.round_trip_verified ? <Badge tone="ok">Round trip verified</Badge> : <Badge tone="warn">Not yet verified end to end</Badge>)}</p>
                {s.endpoint_host && <p><span className="text-mute">Endpoint:</span> <span className="font-mono">{s.endpoint_host}</span></p>}
                <p><span className="text-mute">Blockchain RPC:</span> <span className="font-mono">{s.blockchain_endpoint_host ?? "not configured"}</span></p>
                {s.problems.length > 0 && <Alert kind="warn"><ul className="list-disc space-y-1 pl-5">{s.problems.map((p) => <li key={p}>{PROBLEMS[p] ?? humanize(p)}</li>)}</ul></Alert>}
                <p><span className="text-mute">Last registration:</span> {fmtDate(s.last_registered_at)}</p>
                <p><span className="text-mute">Last Registry + blockchain verification:</span> {fmtDate(s.last_readback_verified_at)}</p>
                {s.last_error && <Alert kind="error">Last error: <strong>{s.last_error.code}</strong> — {s.last_error.message} {s.last_error.at && <span className="opacity-80">({fmtDate(s.last_error.at)})</span>}</Alert>}
                <p className="text-xs text-mute">To prove the contract against the real service, run <code className="rounded bg-paper-deep px-1">python -m app.cli registry-smoke-test --confirm</code> on the server (it may consume registry credits).</p>
              </div>
            </Card>
            <Card title="Contract in use">
              <dl className="space-y-3 text-sm">
                <div><dt className="font-medium">Create record</dt><dd className="font-mono text-xs">POST {s.contract.create_path ?? "—"}</dd><dd className="text-xs text-mute">{s.contract.create_path_basis}</dd></div>
                <div><dt className="font-medium">Read record</dt><dd className="font-mono text-xs">GET {s.contract.read_path_template ?? "—"}</dd><dd className="text-xs text-warn">{s.contract.read_path_basis}</dd></div>
                <div><dt className="font-medium">On-chain checksum</dt><dd className="font-mono text-xs">{s.contract.checksum_method}</dd><dd className="text-xs text-mute">{s.contract.checksum_basis}</dd></div>
                <div><dt className="font-medium">Authentication</dt><dd className="text-xs">API key {s.contract.api_key_configured ? "configured" : "not set"} · header name {s.contract.auth_header_configured ? "configured" : "not set"}</dd><dd className="text-xs text-warn">{s.contract.auth_basis}</dd></div>
              </dl>
            </Card>
            <Card title="Registrations by status" className="lg:col-span-2">
              <div className="flex flex-wrap gap-4">
                {(Object.keys(s.counts) as RegistryStatus[]).map((k) => <div key={k} className="min-w-[8rem]"><RegistryBadge status={k} /><p className="mt-1 text-2xl font-semibold tabular-nums">{s.counts[k]}</p></div>)}
              </div>
            </Card>
          </div>
        )}
      </QueryState>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-mute">Registry records</h2>
        <Select aria-label="Filter by status" className="w-52" value={filter} onChange={(e) => { setFilter(e.target.value); setPage(1); }}>
          <option value="">All statuses</option>{["pending", "retry_scheduled", "submitted", "registered", "failed"].map((v) => <option key={v} value={v}>{humanize(v)}</option>)}
        </Select>
      </div>
      {retry.isError && <Alert kind="error" className="mb-3">{errMsg(retry.error)}</Alert>}
      <QueryState query={records} emptyWhen={(d) => d.items.length === 0} empty={<Empty title="No registry records" hint="Records are created when evidence is uploaded and when incidents are reported or acknowledged." />}>
        {(d) => (
          <>
            <TableWrap>
              <table>
                <thead><tr><th className="th">Subject</th><th className="th">Status</th><th className="th">Attempts</th><th className="th">Registry identifier</th><th className="th">TAR checksum</th><th className="th">Detail</th><th className="th" /></tr></thead>
                <tbody>
                  {d.items.map((r) => (
                    <tr key={r.id} className="rowline">
                      <td className="td">{r.subject_type === "evidence_version" ? "Evidence version" : "Chain checkpoint"}<br />{r.incident_id && <Link className="font-mono text-xs text-brand-700 hover:underline" to={`/incidents/${r.incident_id}`}>{r.subject_id.slice(0, 8)}…</Link>}</td>
                      <td className="td"><RegistryBadge status={r.status} />{r.readback_verified_at && <p className="mt-1 text-xs text-ok">Registry + chain verified</p>}</td>
                      <td className="td">{r.attempts}{r.ambiguous_attempts > 0 && <p className="text-xs text-warn" title="An attempt ended without a definite answer. The registry may hold more than one record.">{r.possible_duplicate ? "possible duplicate" : `${r.ambiguous_attempts} unclear`}</p>}</td>
                      <td className="td break-all font-mono text-xs">{r.external_id ?? r.external_receipt ?? "—"}</td>
                      <td className="td break-all font-mono text-xs">{r.external_checksum ?? "—"}{r.external_version != null && <p className="mt-1 text-mute">version {r.external_version}</p>}</td>
                      <td className="td text-xs">{r.last_error_code ? <span className="text-bad">{r.last_error_code}</span> : "—"}{r.status === "retry_scheduled" && <p className="text-mute">next {fmtDate(r.next_attempt_at)}</p>}{r.last_error_message && <p className="max-w-xs text-mute">{r.last_error_message}</p>}</td>
                      <td className="td text-right">{can("registry:manage") && ["failed", "retry_scheduled", "pending"].includes(r.status) && <Button variant="secondary" loading={retry.isPending && retry.variables === r.id} onClick={() => retry.mutate(r.id)}>Retry now</Button>}</td>
                    </tr>
                  ))}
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
