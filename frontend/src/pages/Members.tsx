import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FormEvent, useState } from "react";
import { z } from "zod";
import { Badge } from "../components/badges";
import { Alert, Button, Card, Empty, Field, Input, PageHeader, QueryState, Select, TableWrap } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg, fmtDate, humanize } from "../lib/format";
import { fieldErrors } from "../lib/forms";
import type { Invitation, Member } from "../lib/types";

const ROLES: [string, string][] = [["owner", "Organization Owner"], ["security_admin", "Security Administrator"], ["security_analyst", "Security Analyst"], ["auditor", "Auditor"], ["viewer", "Viewer"]];
const emailSchema = z.object({ email: z.string().trim().email("Enter a valid e-mail address.") });

export default function Members() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const manage = can("member:manage");
  const invite = can("invitation:manage");
  const members = useQuery({ queryKey: ["members"], queryFn: () => api.get<{ items: Member[] }>("/members") });
  const invitations = useQuery({ queryKey: ["invitations"], enabled: invite, queryFn: () => api.get<{ items: Invitation[] }>("/invitations") });
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["members"] }); void qc.invalidateQueries({ queryKey: ["invitations"] }); };
  const changeRole = useMutation({ mutationFn: (v: { id: string; role: string }) => api.patch(`/members/${v.id}`, { role: v.role }), onSuccess: refresh });
  const remove = useMutation({ mutationFn: (id: string) => api.del(`/members/${id}`), onSuccess: refresh });
  const revoke = useMutation({ mutationFn: (id: string) => api.del(`/invitations/${id}`), onSuccess: refresh });
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("security_analyst");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [last, setLast] = useState<Invitation | null>(null);
  const create = useMutation({ mutationFn: () => api.post<Invitation>("/invitations", { email: email.trim().toLowerCase(), role }), onSuccess: (inv) => { setLast(inv); setEmail(""); refresh(); } });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const parsed = emailSchema.safeParse({ email });
    if (!parsed.success) { setErrors(fieldErrors(parsed.error)); return; }
    setErrors({});
    create.mutate();
  };
  const actionError = changeRole.error ?? remove.error ?? revoke.error;
  return (
    <>
      <PageHeader title="Members" subtitle="People in your organization and their roles. Permissions are enforced by the server on every request; removing a member takes effect immediately." />
      {actionError && <Alert kind="error" className="mb-4">{errMsg(actionError)}</Alert>}
      <QueryState query={members}>
        {(d) => (
          <TableWrap>
            <table>
              <thead><tr><th className="th">Name</th><th className="th">E-mail</th><th className="th">Role</th><th className="th">Joined</th><th className="th" /></tr></thead>
              <tbody>
                {d.items.map((m) => (
                  <tr key={m.id} className="rowline">
                    <td className="td font-medium">{m.full_name} {m.is_self && <Badge tone="brand">you</Badge>}</td>
                    <td className="td text-mute">{m.email}</td>
                    <td className="td">{manage ? (
                      <Select aria-label={`Role of ${m.full_name}`} className="w-52" value={m.role} onChange={(e) => changeRole.mutate({ id: m.id, role: e.target.value })}>
                        {ROLES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                      </Select>) : humanize(m.role)}</td>
                    <td className="td text-mute">{fmtDate(m.joined_at)}</td>
                    <td className="td text-right">{manage && <Button variant="ghost" onClick={() => { if (window.confirm(`Remove ${m.full_name} from the organization?`)) remove.mutate(m.id); }}>Remove</Button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </QueryState>
      {invite && (
        <div className="mt-8 grid gap-6 lg:grid-cols-2">
          <Card title="Invite someone">
            <form onSubmit={submit} className="space-y-4" noValidate>
              {create.isError && <Alert kind="error">{errMsg(create.error)}</Alert>}
              <Field label="E-mail" htmlFor="inv-email" error={errors.email}><Input id="inv-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} /></Field>
              <Field label="Role" htmlFor="inv-role"><Select id="inv-role" value={role} onChange={(e) => setRole(e.target.value)}>{ROLES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select></Field>
              <Button type="submit" loading={create.isPending}>Create invitation</Button>
            </form>
            {last?.accept_url && (
              <Alert kind="success" className="mt-4">
                <p>{last.email_sent ? "An e-mail was sent. " : "No e-mail was sent (delivery is not configured). "}Share this link <strong>only</strong> with {last.email}; it works once and expires on {fmtDate(last.expires_at)}.</p>
                <p className="mt-2 break-all rounded bg-white/70 p-2 font-mono text-xs text-ink-900">{last.accept_url}</p>
              </Alert>
            )}
          </Card>
          <Card title="Invitations">
            <QueryState query={invitations} emptyWhen={(d) => d.items.length === 0} empty={<Empty title="No invitations" />}>
              {(d) => (
                <ul className="divide-y divide-paper-edge text-sm">
                  {d.items.map((i) => (
                    <li key={i.id} className="flex items-center justify-between gap-3 py-2.5"><span><span className="font-medium">{i.email}</span><br /><span className="text-xs text-mute">{humanize(i.role)} · {fmtDate(i.created_at)}</span></span>
                      <span className="flex items-center gap-2"><Badge tone={i.status === "accepted" ? "ok" : i.status === "pending" ? "brand" : "neutral"}>{i.status}</Badge>
                        {i.status === "pending" && <Button variant="ghost" onClick={() => revoke.mutate(i.id)}>Revoke</Button>}</span></li>
                  ))}
                </ul>
              )}
            </QueryState>
          </Card>
        </div>
      )}
    </>
  );
}
