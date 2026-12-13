import { useState } from "react";
import { shortHash } from "../lib/format";
import { cx } from "./ui";

/** Eight small colour cells derived from the first 8 bytes of a hash: a quick visual way to
 *  notice that two hashes differ. It is decoration for humans, never a substitute for comparing hashes. */
export function Fingerprint({ hash }: { hash: string }) {
  const cells = Array.from({ length: 8 }, (_, i) => parseInt(hash.slice(i * 2, i * 2 + 2) || "00", 16) || 0);
  return (
    <span aria-hidden="true" className="inline-flex items-center gap-[2px]">
      {cells.map((v, i) => (
        <span key={i} className="inline-block h-3.5 w-1.5 rounded-[1px]"
          style={{ backgroundColor: `hsl(${Math.round((v / 256) * 360)} 42% ${34 + (v % 5) * 4}%)` }} />
      ))}
    </span>
  );
}

export function Hash({ value, full = false, className }: { value: string | null | undefined; full?: boolean; className?: string }) {
  const [copyState, setCopyState] = useState<"copied" | "unavailable" | null>(null);
  if (!value) return <span className="text-mute">—</span>;
  const copy = async () => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(value);
      setCopyState("copied");
    } catch {
      setCopyState("unavailable");
    }
    window.setTimeout(() => setCopyState(null), 2500);
  };
  return (
    <button type="button" onClick={() => void copy()} aria-label={`${copyState === "copied" ? "Copied" : "Copy"} SHA-256 ${value}`} title={`${value} — click to copy`}
      className={cx("inline-flex max-w-full items-center gap-2 rounded px-1 py-0.5 text-left font-mono text-xs text-ink-800 hover:bg-paper-deep", className)}>
      <Fingerprint hash={value} />
      <span className={full ? "break-all" : ""}>{full ? value : shortHash(value)}</span>
      {copyState && <span role="status" aria-live="polite" className={copyState === "copied" ? "text-ok" : "text-warn"}>{copyState === "copied" ? "copied" : "copy unavailable; select manually"}</span>}
    </button>
  );
}
