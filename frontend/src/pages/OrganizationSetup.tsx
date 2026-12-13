import { useMutation } from "@tanstack/react-query";
import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { z } from "zod";
import { Alert, Button, Card, Field, Input } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg, slugify } from "../lib/format";
import { extractToken, fieldErrors } from "../lib/forms";
import type { Session } from "../lib/types";

const schema = z.object({
  name: z.string().trim().min(3, "At least 3 characters."),
  slug: z.string().regex(/^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/, "3–63 characters: lowercase letters, digits and hyphens."),
});

export default function OrganizationSetup() {
  const { session, setSession, signOut } = useAuth();
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [invite, setInvite] = useState("");
  const enter = (s: Session) => { setSession(s); navigate("/", { replace: true }); };
  const create = useMutation({
    mutationFn: async () => { await api.post("/organizations", { name: name.trim(), slug }); return api.get<Session>("/auth/me"); },
    onSuccess: enter,
  });
  const choose = useMutation({ mutationFn: (organization_id: string) => api.post<Session>("/auth/switch-organization", { organization_id }), onSuccess: enter });
  const accept = useMutation({
    mutationFn: async () => { await api.post("/invitations/accept", { token: extractToken(invite) }); return api.get<Session>("/auth/me"); },
    onSuccess: enter,
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const parsed = schema.safeParse({ name, slug });
    if (!parsed.success) { setErrors(fieldErrors(parsed.error)); return; }
    setErrors({});
    create.mutate();
  };
  return (
    <div className="mx-auto max-w-2xl space-y-6 px-4 py-10">
      <div className="flex items-end justify-between">
        <div><p className="text-xs font-bold tracking-[0.2em] text-mute">TRUSTMESH</p><h1 className="text-2xl font-semibold">Organization setup</h1>
          <p className="text-sm text-mute">Signed in as {session?.user.email}</p></div>
        <Button variant="secondary" onClick={() => void signOut().then(() => navigate("/login"))}>Sign out</Button>
      </div>
      {!!session?.memberships.length && (
        <Card title="Your organizations">
          <ul className="space-y-2">
            {session.memberships.map((m) => (
              <li key={m.organization_id} className="flex items-center justify-between gap-3 rounded-md border border-paper-edge px-4 py-3">
                <span><span className="font-medium">{m.organization_name}</span> <span className="text-xs text-mute">· {m.role.replace(/_/g, " ")}</span></span>
                <Button variant="secondary" loading={choose.isPending} onClick={() => choose.mutate(m.organization_id)}>Open</Button>
              </li>
            ))}
          </ul>
          {choose.isError && <Alert kind="error" className="mt-3">{errMsg(choose.error)}</Alert>}
        </Card>
      )}
      <Card title="Create an organization">
        <form onSubmit={submit} className="space-y-4" noValidate>
          {create.isError && <Alert kind="error">{errMsg(create.error)}</Alert>}
          <Field label="Organization name" htmlFor="org-name" error={errors.name}>
            <Input id="org-name" value={name} onChange={(e) => { setName(e.target.value); if (!slugTouched) setSlug(slugify(e.target.value)); }} />
          </Field>
          <Field label="Identifier" htmlFor="org-slug" error={errors.slug} hint="Other organizations use this exact identifier to send you incidents.">
            <Input id="org-slug" value={slug} onChange={(e) => { setSlugTouched(true); setSlug(e.target.value.toLowerCase()); }} />
          </Field>
          <Button type="submit" loading={create.isPending}>Create organization</Button>
        </form>
      </Card>
      <Card title="Join with an invitation">
        <div className="space-y-4">
          {accept.isError && <Alert kind="error">{errMsg(accept.error)}</Alert>}
          <Field label="Invitation link or code" htmlFor="invite"><Input id="invite" value={invite} onChange={(e) => setInvite(e.target.value)} /></Field>
          <Button variant="secondary" disabled={!invite.trim()} loading={accept.isPending} onClick={() => accept.mutate()}>Accept invitation</Button>
        </div>
      </Card>
    </div>
  );
}
