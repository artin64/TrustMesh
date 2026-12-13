import { useMutation } from "@tanstack/react-query";
import { FormEvent, useState } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { z } from "zod";
import { AuthFrame } from "../components/AuthFrame";
import { Alert, Button, Field, Input } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg } from "../lib/format";
import { fieldErrors } from "../lib/forms";

const schema = z.object({ email: z.string().trim().email("Enter a valid e-mail address."), password: z.string().min(1, "Enter your password.") });

export default function Login() {
  const { session, signIn } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from ?? "/";
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [forgot, setForgot] = useState(false);
  const login = useMutation({
    mutationFn: () => signIn(email.trim(), password),
    onSuccess: (s) => navigate(s.active_organization ? from : "/setup", { replace: true }),
  });
  const reset = useMutation({ mutationFn: () => api.post("/auth/password-reset/request", { email: email.trim() }) });
  if (session) return <Navigate to="/" replace />;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const parsed = schema.safeParse({ email, password });
    if (!parsed.success) { setErrors(fieldErrors(parsed.error)); return; }
    setErrors({});
    login.mutate();
  };

  return (
    <AuthFrame title="Sign in" subtitle="Use your organization account.">
      <form onSubmit={submit} className="space-y-4" noValidate>
        {login.isError && <Alert kind="error">{errMsg(login.error)}</Alert>}
        <Field label="E-mail" htmlFor="email" error={errors.email}>
          <Input id="email" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} />
        </Field>
        <Field label="Password" htmlFor="password" error={errors.password}>
          <Input id="password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
        <Button type="submit" loading={login.isPending} className="w-full">Sign in</Button>
      </form>
      <div className="mt-6 space-y-3 text-sm">
        <button type="button" className="text-brand-700 underline" onClick={() => setForgot((v) => !v)}>Forgot your password?</button>
        {forgot && (
          <div className="rounded-md border border-paper-edge bg-white p-4">
            {reset.isSuccess ? <Alert kind="success">If the account exists, a reset link has been sent.</Alert> : (
              <div className="space-y-3">
                <p className="text-mute">Enter your e-mail above, then request a reset link.</p>
                {reset.isError && <Alert kind="error">{errMsg(reset.error)}</Alert>}
                <Button variant="secondary" loading={reset.isPending} disabled={!email.trim()} onClick={() => reset.mutate()}>Send reset link</Button>
              </div>
            )}
          </div>
        )}
        <p className="text-mute">New to TrustMesh? <Link className="text-brand-700 underline" to="/register">Create an account</Link></p>
      </div>
    </AuthFrame>
  );
}
