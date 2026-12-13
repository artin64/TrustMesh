import { useMutation } from "@tanstack/react-query";
import { FormEvent, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { AuthFrame } from "../components/AuthFrame";
import { Alert, Button, Field, Input } from "../components/ui";
import { api } from "../lib/api";
import { errMsg } from "../lib/format";

export default function ResetPassword() {
  const [params] = useSearchParams();
  const token = params.get("token") ?? "";
  const [password, setPassword] = useState("");
  const [localError, setLocalError] = useState("");
  const confirm = useMutation({ mutationFn: () => api.post("/auth/password-reset/confirm", { token, new_password: password }) });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (password.length < 12) { setLocalError("Use at least 12 characters."); return; }
    setLocalError("");
    confirm.mutate();
  };
  return (
    <AuthFrame title="Choose a new password" subtitle="All existing sessions will be signed out.">
      {!token ? <Alert kind="error">This link is missing its token. Request a new reset link from the sign-in page.</Alert>
        : confirm.isSuccess ? <Alert kind="success">Password changed. <Link className="underline" to="/login">Sign in</Link></Alert> : (
          <form onSubmit={submit} className="space-y-4" noValidate>
            {confirm.isError && <Alert kind="error">{errMsg(confirm.error)}</Alert>}
            <Field label="New password" htmlFor="pw" error={localError}><Input id="pw" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
            <Button type="submit" loading={confirm.isPending} className="w-full">Change password</Button>
          </form>
        )}
    </AuthFrame>
  );
}
