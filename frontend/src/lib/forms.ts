import type { ZodError } from "zod";

/** First message per field from a zod error. */
export function fieldErrors(error: ZodError): Record<string, string> {
  const out: Record<string, string> = {};
  for (const issue of error.issues) {
    const key = String(issue.path[0] ?? "form");
    if (!(key in out)) out[key] = issue.message;
  }
  return out;
}

/** Accepts a bare token or a pasted invitation link. */
export function extractToken(input: string): string {
  const text = input.trim();
  try { return new URL(text).searchParams.get("token") ?? text; } catch { return text; }
}
