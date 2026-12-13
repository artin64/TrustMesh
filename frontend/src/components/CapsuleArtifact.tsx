import { useId } from "react";
import { cx } from "./ui";

/** Small vector rendering of a sealed, rounded evidence capsule. */
export function CapsuleArtifact({ sealed = false, className }: { sealed?: boolean; className?: string }) {
  const id = useId().replace(/:/g, "");
  const shell = `${id}-shell`;
  const depth = `${id}-depth`;
  const top = `${id}-top`;
  const side = `${id}-side`;
  const pane = `${id}-pane`;
  const accent = sealed ? "#B7EC79" : "#76D7B5";
  const shellPath = "M47 11h34c12 0 19 9 19 22v53c0 10-5 16-13 21l-17 10c-4 2-8 2-12 0l-17-10c-8-5-13-11-13-21V33c0-13 7-22 19-22Z";

  return <svg viewBox="0 0 128 128" aria-hidden="true" focusable="false" className={cx("capsule-art", className)}>
    <defs>
      <linearGradient id={shell} x1="33" y1="18" x2="102" y2="105" gradientUnits="userSpaceOnUse"><stop stopColor="#254C43" stopOpacity=".9"/><stop offset=".48" stopColor="#14312F" stopOpacity=".96"/><stop offset="1" stopColor="#091B25"/></linearGradient>
      <linearGradient id={depth} x1="32" y1="82" x2="100" y2="117" gradientUnits="userSpaceOnUse"><stop stopColor="#14624F"/><stop offset=".5" stopColor="#0A3A38"/><stop offset="1" stopColor="#071922"/></linearGradient>
      <linearGradient id={top} x1="38" y1="14" x2="88" y2="41" gradientUnits="userSpaceOnUse"><stop stopColor="#DFFFC0" stopOpacity=".78"/><stop offset=".38" stopColor="#84DBAF" stopOpacity=".58"/><stop offset="1" stopColor="#329C91" stopOpacity=".36"/></linearGradient>
      <linearGradient id={side} x1="31" y1="39" x2="48" y2="91" gradientUnits="userSpaceOnUse"><stop stopColor="#8DF0C1" stopOpacity=".42"/><stop offset="1" stopColor="#75DFAE" stopOpacity=".03"/></linearGradient>
      <linearGradient id={pane} x1="47" y1="52" x2="81" y2="92" gradientUnits="userSpaceOnUse"><stop stopColor="#173B37"/><stop offset="1" stopColor="#0B2028"/></linearGradient>
      <radialGradient id={`${id}-core`} cx="0" cy="0" r="1" gradientTransform="matrix(6 6 -6 6 63 63)" gradientUnits="userSpaceOnUse"><stop stopColor="#F4FFD6"/><stop offset=".46" stopColor={accent}/><stop offset="1" stopColor="#168D7B"/></radialGradient>
    </defs>
    <ellipse cx="65" cy="117" rx="28" ry="4.8" fill="#23BA91" opacity=".12"/>
    <path d={shellPath} transform="translate(0 5)" fill={`url(#${depth})`} stroke="#052F2D" strokeWidth="1.5" strokeLinejoin="round"/>
    <path d={shellPath} fill={`url(#${shell})`} stroke={accent} strokeOpacity={sealed ? ".7" : ".48"} strokeWidth="1.5" strokeLinejoin="round"/>
    <path d="M47 12h34c11 0 17 8 17 20v9H30v-9c0-12 6-20 17-20Z" fill={`url(#${top})`} opacity=".78"/>
    <path d="M31 37v49c0 8 4 13 11 18l6 4V41l-17-4Z" fill={`url(#${side})`}/>
    <path d="M47 12c-11 0-17 8-17 20v8m68 0v-8c0-12-6-20-17-20" fill="none" stroke="#F1FFD9" strokeOpacity=".52" strokeWidth="1" strokeLinecap="round"/>
    <path d="M30 39c18 9 50 9 68 0v6c-19 10-49 10-68 0v-6Z" fill="#071B22" fillOpacity=".62" stroke={accent} strokeOpacity=".48" strokeWidth=".9"/>
    <path d="M34 41c17 7 43 7 60 0" fill="none" stroke="#F0FFD8" strokeOpacity=".43" strokeWidth=".8" strokeLinecap="round"/>
    <rect x="46" y="54" width="36" height="40" rx="9" fill={`url(#${pane})`} stroke="#B8F2CB" strokeOpacity=".28" strokeWidth="1"/>
    <path d="M52 61h24v25H52z" fill="none" stroke="#A7EDC7" strokeOpacity=".2" strokeWidth=".8"/>
    <path d="M56 65v16m0-16 8 7 8-7m-16 16 8-9 8 9" fill="none" stroke={accent} strokeOpacity=".82" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
    <circle cx="56" cy="65" r="2.2" fill={`url(#${id}-core)`}/><circle cx="72" cy="65" r="2.2" fill={`url(#${id}-core)`}/><circle cx="64" cy="72" r="2.7" fill={`url(#${id}-core)`}/><circle cx="56" cy="81" r="2.2" fill={`url(#${id}-core)`}/><circle cx="72" cy="81" r="2.2" fill={`url(#${id}-core)`}/>
    <path d="M54 101 64 107l10-6" fill="none" stroke={accent} strokeOpacity=".43" strokeWidth="1.1" strokeLinecap="round"/>
  </svg>;
}
