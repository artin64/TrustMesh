import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { api, ApiError, setCsrfToken } from "./api";
import type { Session } from "./types";
import { Button, Loading } from "../components/ui";

interface AuthValue {
  session: Session | null;
  can: (permission: string) => boolean;
  signIn: (email: string, password: string) => Promise<Session>;
  signOut: () => Promise<void>;
  setSession: (s: Session) => void;
  refresh: () => Promise<unknown>;
}
const Ctx = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const query = useQuery<Session | null>({
    queryKey: ["session"],
    retry: false,
    queryFn: async () => {
      try { return await api.get<Session>("/auth/me", undefined, 15_000); }
      catch (e) { if (e instanceof ApiError && e.status === 401) return null; throw e; }
    },
  });
  const session = query.data ?? null;
  useEffect(() => { setCsrfToken(session?.csrf_token ?? null); }, [session]);

  const setSession = useCallback((s: Session) => { setCsrfToken(s.csrf_token); qc.setQueryData(["session"], s); }, [qc]);
  const signIn = useCallback(async (email: string, password: string) => {
    const s = await api.post<Session>("/auth/login", { email, password });
    // Keep the active session query observed by AuthProvider. Clearing the
    // entire QueryClient can detach that observer, leaving the UI unauthenticated
    // after a successful login (especially during registration + auto-login).
    await qc.cancelQueries();
    qc.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" });
    setSession(s);
    return s;
  }, [qc, setSession]);
  const signOut = useCallback(async () => {
    try { await api.post("/auth/logout"); } catch { /* the cookie may already be invalid */ }
    setCsrfToken(null);
    await qc.cancelQueries();
    qc.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" });
    qc.setQueryData(["session"], null);
  }, [qc]);

  const value = useMemo<AuthValue>(() => ({
    session, setSession, signIn, signOut, refresh: () => qc.invalidateQueries({ queryKey: ["session"] }),
    can: (p: string) => !!session?.permissions.includes(p),
  }), [session, setSession, signIn, signOut, qc]);

  if (query.isLoading) return <Loading label="Checking your secure session…" />;
  return <Ctx.Provider value={value}>
    {query.isError && query.data === undefined && <div className="sticky top-0 z-50 border-b border-warn/30 bg-[#251f13] px-4 py-3 text-[#ffe3a1]" role="status">
      <div className="mx-auto flex max-w-[1640px] flex-wrap items-center justify-between gap-3">
        <p className="text-sm">Session check unavailable: {query.error instanceof ApiError ? query.error.message : "the service could not be reached."}</p>
        <Button variant="secondary" className="min-h-9 border-white/10 bg-white/5 text-[#ffe3a1] hover:bg-white/10" onClick={() => void query.refetch()} loading={query.isFetching}>Retry connection</Button>
      </div>
    </div>}
    {children}
  </Ctx.Provider>;
}

export function useAuth(): AuthValue {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth must be used inside AuthProvider");
  return v;
}

/** Requires a session; with requireOrg also requires an active organization. */
export function RequireAuth({ children, requireOrg = true }: { children: ReactNode; requireOrg?: boolean }) {
  const { session } = useAuth();
  const location = useLocation();
  if (!session) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  if (requireOrg && !session.active_organization) return <Navigate to="/setup" replace />;
  return <>{children}</>;
}

/** Keep direct navigation consistent with the server-enforced permission matrix. */
export function RequirePermission({ permission, children }: { permission: string; children: ReactNode }) {
  const { can } = useAuth();
  if (can(permission)) return <>{children}</>;
  return (
    <section role="alert" className="mx-auto max-w-2xl rounded-md border border-warn/30 bg-warn-bg p-6">
      <p className="section-eyebrow">Access not available</p>
      <h1 className="mt-2 text-xl font-semibold text-ink-900">Your role cannot open this workspace</h1>
      <p className="mt-2 text-sm leading-6 text-mute">This area requires <code className="rounded bg-white px-1">{permission}</code>. Ask your organization administrator if you need access.</p>
    </section>
  );
}
