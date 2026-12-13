import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FormEvent, useState } from "react";
import { Badge } from "../components/badges";
import { Alert, Button, Card, Empty, Field, Input, PageHeader, QueryState } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg, fmtDate } from "../lib/format";
import type { SessionRow } from "../lib/types";

export default function Settings() {
  const { session, can, refresh } = useAuth();
  const qc = useQueryClient();
  const org = useQuery({ queryKey: ["org-current"], queryFn: () => api.get<{ id: string; name: string; slug: string; created_at: string }>("/organizations/current") });
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: () => api.get<{ items: SessionRow[] }>("/auth/sessions") });
  const [name, setName] = useState("");
  const rename = useMutation({ mutationFn: () => api.patch("/organizations/current", { name: name.trim() }), onSuccess: () => { void qc.invalidateQueries({ queryKey: ["org-current"] }); void refresh(); } });
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [localError, setLocalError] = useState("");
  const change = useMutation({ mutationFn: () => api.post("/auth/change-password", { current_password: current, new_password: next }), onSuccess: () => { setCurrent(""); setNext(""); void qc.invalidateQueries({ queryKey: ["sessions"] }); } });
  const revoke = useMutation({ mutationFn: (id: string) => api.del(`/auth/sessions/${id}`), onSuccess: () => qc.invalidateQueries({ queryKey: ["sessions"] }) });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (next.length < 12) { setLocalError("The new password must have at least 12 characters."); return; }
    setLocalError("");
    change.mutate();
  };
  return (
    <>
      <PageHeader title="Settings" />
      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Organization">
          <QueryState query={org}>
            {(o) => (
              <div className="space-y-4 text-sm">
                <dl className="space-y-1"><div className="flex justify-between"><dt className="text-mute">Name</dt><dd>{o.name}</dd></div>
                  <div className="flex justify-between"><dt className="text-mute">Identifier</dt><dd className="font-mono">{o.slug}</dd></div>
                  <div className="flex justify-between"><dt className="text-mute">Created</dt><dd>{fmtDate(o.created_at)}</dd></div></dl>
                {can("org:update") ? (
                  <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); if (name.trim().length >= 3) rename.mutate(); }}>
                    {rename.isError && <Alert kind="error">{errMsg(rename.error)}</Alert>}
                    {rename.isSuccess && <Alert kind="success">Organization renamed.</Alert>}
                    <Field label="Rename organization" htmlFor="org-rename"><Input id="org-rename" value={name} onChange={(e) => setName(e.target.value)} placeholder={o.name} /></Field>
                    <Button type="submit" variant="secondary" loading={rename.isPending} disabled={name.trim().length < 3}>Rename</Button>
                  </form>
                ) : <p className="text-mute">Only an organization owner can rename it.</p>}
              </div>
            )}
          </QueryState>
        </Card>
        <Card title="Your account">
          <dl className="mb-5 space-y-1 text-sm"><div className="flex justify-between"><dt className="text-mute">Name</dt><dd>{session?.user.full_name}</dd></div>
            <div className="flex justify-between"><dt className="text-mute">E-mail</dt><dd>{session?.user.email}</dd></div>
            <div className="flex justify-between"><dt className="text-mute">Role here</dt><dd>{session?.active_organization?.role.replace(/_/g, " ")}</dd></div></dl>
          <form onSubmit={submit} className="space-y-3" noValidate>
            {(localError || change.isError) && <Alert kind="error">{localError || errMsg(change.error)}</Alert>}
            {change.isSuccess && <Alert kind="success">Password changed. Your other sessions were signed out.</Alert>}
            <Field label="Current password" htmlFor="pw-current"><Input id="pw-current" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} /></Field>
            <Field label="New password" htmlFor="pw-new" hint="At least 12 characters."><Input id="pw-new" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} /></Field>
            <Button type="submit" variant="secondary" loading={change.isPending}>Change password</Button>
          </form>
        </Card>
        <Card title="Active sessions" className="lg:col-span-2">
          {revoke.isError && <Alert kind="error" className="mb-3">{errMsg(revoke.error)}</Alert>}
          <QueryState query={sessions} emptyWhen={(d) => d.items.length === 0} empty={<Empty title="No active sessions" />}>
            {(d) => (
              <ul className="divide-y divide-paper-edge text-sm">
                {d.items.map((s) => (
                  <li key={s.id} className="flex flex-wrap items-center justify-between gap-3 py-3"><span><span className="break-all">{s.user_agent ?? "Unknown device"}</span><br /><span className="text-xs text-mute">{s.ip ?? "unknown address"} · last active {fmtDate(s.last_seen_at)}</span></span>
                    {s.current ? <Badge tone="ok">this session</Badge> : <Button variant="secondary" onClick={() => revoke.mutate(s.id)}>Sign out</Button>}</li>
                ))}
              </ul>
            )}
          </QueryState>
        </Card>
      </div>
    </>
  );
}
