import { useId } from "react";
import { cx } from "./ui";

type BrandMarkProps = { className?: string };

/** A quiet, flat mesh monogram designed to stay clear at app-icon size. */
export function TrustmeshMark({ className }: BrandMarkProps) {
  const id = useId().replace(/:/g, "");
  const edge = `${id}-edge`;
  const face = `${id}-face`;
  return <svg viewBox="0 0 64 64" aria-hidden="true" focusable="false" className={cx("tm-brand-mark shrink-0", className)}>
    <defs>
      <linearGradient id={edge} x1="10" y1="9" x2="54" y2="55" gradientUnits="userSpaceOnUse"><stop stopColor="#C8F58F"/><stop offset=".54" stopColor="#69DBA3"/><stop offset="1" stopColor="#35BFA1"/></linearGradient>
      <linearGradient id={face} x1="18" y1="5" x2="47" y2="58" gradientUnits="userSpaceOnUse"><stop stopColor="#17362F"/><stop offset="1" stopColor="#0C2028"/></linearGradient>
    </defs>
    <path d="M32 4.5 55 17.8v28.4L32 59.5 9 46.2V17.8L32 4.5Z" fill={`url(#${face})`} stroke={`url(#${edge})`} strokeWidth="2.2" strokeLinejoin="round"/>
    <path d="M17 43V21h5l10 11 10-11h5v22" fill="none" stroke={`url(#${edge})`} strokeWidth="3.6" strokeLinecap="round" strokeLinejoin="round"/>
    <path d="M19 16.5h26" stroke="#D8FFAB" strokeOpacity=".92" strokeWidth="2.6" strokeLinecap="round"/>
    <circle cx="17" cy="21" r="2.4" fill="#D8FFAB"/><circle cx="47" cy="21" r="2.4" fill="#D8FFAB"/>
    <circle cx="32" cy="32" r="3.4" fill="#F2FFD6" stroke="#54D49C" strokeWidth="1.4"/>
  </svg>;
}

export function TrustmeshBrand({ compact = false, className }: { compact?: boolean; className?: string }) {
  return <span className={cx("tm-wordmark inline-flex min-w-0 items-center gap-3", className)}>
    <TrustmeshMark className={compact ? "h-10 w-10" : "h-[52px] w-[52px]"} />
    <span className="min-w-0">
      <span className={cx("block whitespace-nowrap font-extrabold leading-none tracking-[.105em] text-white", compact ? "text-[17px]" : "text-[21px]")}>TRUST<span className="text-[#a8f366]">MESH</span></span>
      <span className={cx("mt-1 block whitespace-nowrap font-medium tracking-wide text-[#aebdc2]", compact ? "text-[11px]" : "text-xs")}>Proof of exchange</span>
    </span>
  </span>;
}
