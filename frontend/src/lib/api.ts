/** Thin fetch wrapper: same-origin cookies, CSRF header on writes, normalised errors. */
export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details?: unknown, public requestId?: string) {
    super(message);
  }
}

const DEFAULT_REQUEST_TIMEOUT_MS = 45_000;

async function withApiTimeout<T>(operation: (signal: AbortSignal) => Promise<T>, timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS): Promise<T> {
  const controller = new AbortController();
  let timedOut = false;
  const timeout = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  try {
    return await operation(controller.signal);
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (timedOut) {
      throw new ApiError(0, "request_timeout", "The server did not respond in time. Check your connection and try again.");
    }
    throw new ApiError(0, "network_error", "The server cannot be reached. Check your connection and try again.");
  } finally {
    clearTimeout(timeout);
  }
}

let csrfToken: string | null = null;
export const setCsrfToken = (token: string | null): void => { csrfToken = token; };

type Query = Record<string, string | number | boolean | undefined | null>;
interface Options { json?: unknown; form?: FormData; query?: Query; timeoutMs?: number }

async function request<T>(method: string, path: string, opts: Options = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  let body: BodyInit | undefined;
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; body = JSON.stringify(opts.json); }
  else if (opts.form) { body = opts.form; }
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  const qs = opts.query
    ? Object.entries(opts.query).filter(([, v]) => v !== undefined && v !== null && v !== "")
        .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join("&")
    : "";
  return withApiTimeout(async (signal) => {
    const res = await fetch(`/api${path}${qs ? "?" + qs : ""}`, { method, headers, body, credentials: "include", signal });
    if (res.status === 204) return undefined as T;
    const isJson = (res.headers.get("content-type") ?? "").includes("application/json");
    let data: unknown = null;
    if (isJson) {
      try { data = await res.json(); }
      catch (error) {
        if (signal.aborted) throw error;
        throw new ApiError(res.status, "invalid_response", "The server returned an unreadable response.");
      }
    }
    if (!res.ok) {
      const err = (data as { error?: { code?: string; message?: string; details?: unknown; request_id?: string } } | null)?.error;
      throw new ApiError(res.status, err?.code ?? "error", err?.message ?? `Request failed (${res.status}).`, err?.details, err?.request_id ?? res.headers.get("x-request-id") ?? undefined);
    }
    return data as T;
  }, opts.timeoutMs);
}

export const api = {
  get: <T,>(path: string, query?: Query, timeoutMs?: number) => request<T>("GET", path, { query, timeoutMs }),
  getText: (path: string, timeoutMs?: number): Promise<string> => withApiTimeout(async (signal) => {
    const res = await fetch(`/api${path}`, { method: "GET", headers: { Accept: "application/json, text/plain" }, credentials: "include", signal });
    if (!res.ok) {
      const isJson = (res.headers.get("content-type") ?? "").includes("application/json");
      const data = isJson ? await res.json().catch(() => null) as { error?: { code?: string; message?: string; request_id?: string } } | null : null;
      throw new ApiError(res.status, data?.error?.code ?? "error", data?.error?.message ?? `Request failed (${res.status}).`, undefined, data?.error?.request_id ?? res.headers.get("x-request-id") ?? undefined);
    }
    return res.text();
  }, timeoutMs),
  post: <T,>(path: string, json?: unknown) => request<T>("POST", path, { json: json ?? {} }),
  patch: <T,>(path: string, json: unknown) => request<T>("PATCH", path, { json }),
  del: <T,>(path: string) => request<T>("DELETE", path),
  upload: <T,>(path: string, form: FormData) => request<T>("POST", path, { form, timeoutMs: 180_000 }),
};

export const downloadUrl = (evidenceId: string, versionId: string): string =>
  `/api/evidence/${evidenceId}/versions/${versionId}/download`;
