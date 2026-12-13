import { useMutation, useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { AuthFrame } from "../components/AuthFrame";
import { Alert, Button, Loading } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errMsg, fmtDate, humanize } from "../lib/format";

interface Preview { organization_name: string; role: string; email_hint: string; expires_at: string }

export default function AcceptInvitation() {
  const [params] = useSearchParams();
  const token = params.get("token") ?? "";
  const { session, refresh } = useAuth();
  const navigate = useNavigate();
  const preview = useQuery({ queryKey: ["invitation-preview", token], enabled: !!token, queryFn: () => api.post<Preview>("/invitations/preview", { token }) });
  const accept = useMutation({ mutationFn: () => api.post("/invitations/accept", { token }), onSuccess: async () => { await refresh(); navigate("/", { replace: true }); } });
  const decline = useMutation({ mutationFn: () => api.post("/invitations/decline", { token }), onSuccess: () => navigate("/setup", { replace: true }) });
  const next = `/invitations/accept?token=${encodeURIComponent(token)}`;
  return (
    <AuthFrame title="Organization invitation">
      {!token && <Alert kind="error">This link has no invitation token.</Alert>}
      {token && preview.isLoading && <Loading />}
      {token && preview.isError && <Alert kind="error">{errMsg(preview.error)}</Alert>}
      {preview.data && (
        <div className="space-y-5">
          <div className="rounded-lg border border-paper-edge bg-white p-5">
            <p className="text-sm text-mute">You are invited to join</p>
            <p className="text-xl font-semibold">{preview.data.organization_name}</p>
            <p className="mt-2 text-sm">as <strong>{humanize(preview.data.role)}</strong> · for {preview.data.email_hint}</p>
            <p className="mt-1 text-xs text-mute">Expires {fmtDate(preview.data.expires_at)}</p>
          </div>
          {accept.isError && <Alert kind="error">{errMsg(accept.error)}</Alert>}
          {session ? (
            <div className="flex gap-3">
              <Button loading={accept.isPending} onClick={() => accept.mutate()}>Accept invitation</Button>
              <Button variant="secondary" loading={decline.isPending} onClick={() => decline.mutate()}>Decline</Button>
            </div>
          ) : (
            <div className="space-y-2 text-sm">
              <p className="text-mute">Sign in with the invited e-mail address to respond.</p>
              <div className="flex gap-3">
                <Link to="/login" state={{ from: next }}><Button>Sign in</Button></Link>
                <Link to={`/register?invitation=${encodeURIComponent(token)}`}><Button variant="secondary">Create account</Button></Link>
              </div>
            </div>
          )}
        </div>
      )}
    </AuthFrame>
  );
}
