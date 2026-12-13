import { ApiError } from "./api";

export const fmtDate = (s: string | null | undefined): string =>
  s ? new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—";
export const fmtBytes = (n: number): string =>
  n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
export const shortHash = (h: string | null | undefined): string => (h ? `${h.slice(0, 8)}…${h.slice(-6)}` : "—");
export const humanize = (s: string): string => s.replace(/[._]/g, " ").replace(/^\w/, (c) => c.toUpperCase());
export const errMsg = (e: unknown): string =>
  e instanceof ApiError ? e.message : e instanceof Error ? e.message : "Something went wrong.";
export const str = (v: unknown): string => (typeof v === "string" ? v : v === null || v === undefined ? "" : String(v));
export const slugify = (s: string): string =>
  s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);
