import type { UseQueryResult } from "@tanstack/react-query";
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from "react";
import { errMsg } from "../lib/format";

export const cx = (...c: Array<string | false | null | undefined>): string => c.filter(Boolean).join(" ");

type Variant = "primary" | "secondary" | "danger" | "ghost";
const VARIANTS: Record<Variant, string> = {
  primary: "bg-signal text-ink-950 hover:bg-signal-dim disabled:bg-signal/50",
  secondary: "border border-paper-edge bg-white text-ink-900 hover:bg-paper-deep disabled:opacity-50",
  danger: "bg-bad text-ink-950 hover:brightness-110 disabled:opacity-50",
  ghost: "text-brand-700 hover:bg-brand-50 disabled:opacity-50",
};

export function Spinner({ small }: { small?: boolean }) {
  return <span aria-hidden="true" className={cx("inline-block animate-spin rounded-full border-2 border-current border-t-transparent", small ? "h-4 w-4" : "h-6 w-6")} />;
}
export function Loading({ label = "Loading…" }: { label?: string }) {
  return <div role="status" className="flex items-center justify-center gap-3 p-10 text-sm text-mute"><Spinner /> {label}</div>;
}

export function Button({ variant = "primary", loading, className, children, disabled, ...rest }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; loading?: boolean }) {
  return (
    <button type="button" {...rest} disabled={disabled || loading}
      className={cx("inline-flex min-h-11 items-center justify-center gap-2 rounded-md px-4 text-sm font-medium transition-colors disabled:cursor-not-allowed", VARIANTS[variant], className)}>
      {loading && <Spinner small />}{children}
    </button>
  );
}

export function Card({ title, actions, children, className }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cx("rounded-md border border-paper-edge bg-white shadow-[0_1px_2px_rgba(9,18,15,0.035)]", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-paper-edge px-4 py-3 sm:px-5">
          <h2 className="text-sm font-semibold tracking-wide text-ink-800">{title}</h2>{actions}
        </header>
      )}
      <div className="p-4 sm:p-5">{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, actions, eyebrow }: { title: string; subtitle?: ReactNode; actions?: ReactNode; eyebrow?: string }) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4 border-b border-paper-edge pb-5">
      <div>{eyebrow && <p className="section-eyebrow mb-2">{eyebrow}</p>}<h1 className="text-[1.8rem] font-semibold leading-tight tracking-[-0.035em] text-ink-900">{title}</h1>{subtitle && <p className="mt-2 max-w-3xl text-sm leading-6 text-mute">{subtitle}</p>}</div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </header>
  );
}

export function Field({ label, htmlFor, error, hint, children }: { label: string; htmlFor?: string; error?: string; hint?: string; children: ReactNode }) {
  return (
    <div className="space-y-1">
      <label htmlFor={htmlFor} className="block text-sm font-medium text-ink-800">{label}</label>
      {children}
      {hint && !error && <p className="text-xs text-mute">{hint}</p>}
      {error && <p role="alert" className="text-xs text-bad">{error}</p>}
    </div>
  );
}
const control = "block min-h-[44px] w-full rounded-md border border-paper-edge bg-white px-3 py-2 text-sm text-ink-900 placeholder:text-ink-300 focus:border-brand-600 disabled:bg-paper-deep";
export const Input = (p: InputHTMLAttributes<HTMLInputElement>) => <input {...p} className={cx(control, p.className)} />;
export const Select = (p: SelectHTMLAttributes<HTMLSelectElement>) => <select {...p} className={cx(control, p.className)} />;
export const Textarea = (p: TextareaHTMLAttributes<HTMLTextAreaElement>) => <textarea {...p} className={cx(control, "min-h-[96px]", p.className)} />;

const ALERT = { error: "border-bad/30 bg-bad-bg text-bad", success: "border-ok/30 bg-ok-bg text-ok", warn: "border-warn/30 bg-warn-bg text-warn", info: "border-brand-600/20 bg-brand-50 text-brand-700" };
export function Alert({ kind = "info", children, className }: { kind?: keyof typeof ALERT; children: ReactNode; className?: string }) {
  return <div role={kind === "error" ? "alert" : "status"} className={cx("rounded-md border px-4 py-3 text-sm", ALERT[kind], className)}>{children}</div>;
}

export function Empty({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-paper-edge bg-white px-6 py-10 text-center">
      <p className="font-medium text-ink-800">{title}</p>
      {hint && <p className="mx-auto mt-1 max-w-md text-sm text-mute">{hint}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function QueryState<T>({ query, children, emptyWhen, empty }: {
  query: UseQueryResult<T, Error>; children: (data: T) => ReactNode; emptyWhen?: (data: T) => boolean; empty?: ReactNode;
}) {
  if (query.isLoading) return <Loading />;
  if (query.isError) {
    return <Alert kind="error">{errMsg(query.error)} <button type="button" className="ml-2 font-medium underline" onClick={() => void query.refetch()}>Retry</button></Alert>;
  }
  const data = query.data as T;
  if (emptyWhen && empty && emptyWhen(data)) return <>{empty}</>;
  return <>{children(data)}</>;
}

export function Pagination({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (total <= pageSize) return null;
  return (
    <nav aria-label="Pagination" className="mt-4 flex flex-wrap items-center justify-between gap-2 text-sm">
      <span className="text-mute">Page {page} of {pages} · {total} total</span>
      <span className="flex gap-2">
        <Button variant="secondary" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</Button>
        <Button variant="secondary" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</Button>
      </span>
    </nav>
  );
}

export const TableWrap = ({ children }: { children: ReactNode }) => <div className="overflow-x-auto rounded-lg border border-paper-edge bg-white">{children}</div>;
