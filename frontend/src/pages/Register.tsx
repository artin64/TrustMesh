import { useMutation } from "@tanstack/react-query";
import { FormEvent, useState } from "react";
import { Link, Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { z } from "zod";
import { AuthFrame } from "../components/AuthFrame";
import { Alert, Button, Field, Input } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg } from "../lib/format";
import { extractToken, fieldErrors } from "../lib/forms";

const schema = z.object({
  full_name: z.string().trim().min(2, "Enter your full name."),
  email: z.string().trim().email("Enter a valid e-mail address."),
  password: z.string().min(12, "Use at least 12 characters. A passphrase works well.").max(128, "At most 128 characters."),
});

export default function Register() {
  const { session, signIn } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [form, setForm] = useState({ full_name: "", email: "", password: "" });
  const [invite, setInvite] = useState(params.get("invitation") ?? "");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm((f) => ({ ...f, [k]: e.target.value }));
  const register = useMutation({
    mutationFn: async () => {
      const token = invite.trim() ? extractToken(invite) : undefined;
      await api.post("/auth/register", { ...form, email: form.email.trim(), full_name: form.full_name.trim(), invitation_token: token });
      await signIn(form.email.trim(), form.password);
      return token;
    },
    onSuccess: (token) => navigate(token ? `/invitations/accept?token=${encodeURIComponent(token)}` : "/setup", { replace: true }),
  });
  if (session) return <Navigate to="/" replace />;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const parsed = schema.safeParse(form);
    if (!parsed.success) { setErrors(fieldErrors(parsed.error)); return; }
    setErrors({});
    register.mutate();
  };
  return (
    <AuthFrame title="Create your account" subtitle="You will create or join an organization next.">
      <form onSubmit={submit} className="space-y-4" noValidate>
        {register.isError && <Alert kind="error">{errMsg(register.error)}</Alert>}
        <Field label="Full name" htmlFor="full_name" error={errors.full_name}><Input id="full_name" autoComplete="name" value={form.full_name} onChange={set("full_name")} /></Field>
        <Field label="E-mail" htmlFor="email" error={errors.email}><Input id="email" type="email" autoComplete="username" value={form.email} onChange={set("email")} /></Field>
        <Field label="Password" htmlFor="password" error={errors.password} hint="At least 12 characters. Avoid common passwords and your e-mail name.">
          <Input id="password" type="password" autoComplete="new-password" value={form.password} onChange={set("password")} />
        </Field>
        <Field label="Invitation link or code (optional)" htmlFor="invite" hint="Required on deployments where public registration is closed.">
          <Input id="invite" value={invite} onChange={(e) => setInvite(e.target.value)} />
        </Field>
        <Button type="submit" loading={register.isPending} className="w-full">Create account</Button>
      </form>
      <p className="mt-6 text-sm text-mute">Already registered? <Link className="text-brand-700 underline" to="/login">Sign in</Link></p>
    </AuthFrame>
  );
}
