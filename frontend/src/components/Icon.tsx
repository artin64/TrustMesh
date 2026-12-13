import type { ReactNode } from "react";

export type IconName = "overview" | "handovers" | "verify" | "acknowledgments" | "incidents" | "evidence"
  | "capsules" | "operations" | "audit" | "registry" | "members" | "settings" | "search" | "bell"
  | "menu" | "close" | "arrow" | "chevron" | "shield" | "activity" | "clock" | "inbox";

const SHAPES: Record<IconName, ReactNode> = {
  overview: <><path d="m3.5 10 8.5-7 8.5 7" /><path d="M5.5 9v11h13V9M9 20v-6h6v6" /></>,
  handovers: <><path d="M4 7h13l-3-3M20 17H7l3 3" /><path d="M17 7v4M7 13v4" /></>,
  verify: <><path d="M12 3 19 6v5c0 4.4-2.9 7.7-7 10-4.1-2.3-7-5.6-7-10V6z" /><path d="m9 12 2 2 4-4" /></>,
  acknowledgments: <><rect x="4" y="4" width="16" height="16" rx="3" /><path d="m8 12 2.5 2.5L16 9" /></>,
  incidents: <><circle cx="12" cy="12" r="9" /><path d="M12 8v5M12 16.5h.01" /></>,
  evidence: <><path d="M6 3.5h8l4 4V20a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4.5a1 1 0 0 1 1-1z" /><path d="M14 3.5v5h5M8 13h8M8 17h6" /></>,
  capsules: <><path d="M4 8h16v12H4zM3 5h18v3H3z" /><path d="M9 12h6M12 11v6" /></>,
  operations: <><path d="M3 12h3l2-6 4 12 3-8 2 4h4" /></>,
  audit: <><path d="M8 6h12M8 12h12M8 18h12" /><circle cx="4" cy="6" r=".8" /><circle cx="4" cy="12" r=".8" /><circle cx="4" cy="18" r=".8" /></>,
  registry: <><path d="m12 3 8 4.5v9L12 21l-8-4.5v-9z" /><path d="m4.5 7.8 7.5 4.4 7.5-4.4M12 12.2V21" /></>,
  members: <><circle cx="9" cy="8" r="3.2" /><path d="M3.5 20a5.5 5.5 0 0 1 11 0M16 5.5a3.2 3.2 0 0 1 0 6.2M17 14.5a5.2 5.2 0 0 1 3.5 5" /></>,
  settings: <><circle cx="12" cy="12" r="3" /><path d="m19.4 15 .1.1 1 1.7-1.8 3.1-2-.4a8 8 0 0 1-1.5.9l-.5 2h-3.6l-.5-2a8 8 0 0 1-1.5-.9l-2 .4-1.8-3.1 1-1.7a7 7 0 0 1 0-1.8l-1-1.7 1.8-3.1 2 .4a8 8 0 0 1 1.5-.9l.5-2h3.6l.5 2a8 8 0 0 1 1.5.9l2-.4 1.8 3.1-1 1.7a7 7 0 0 1-.1 1.8Z" transform="translate(-1 -1) scale(.92)" /></>,
  search: <><circle cx="10.8" cy="10.8" r="6.3" /><path d="m16 16 4.5 4.5" /></>,
  bell: <><path d="M18 9a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4" /></>,
  menu: <><path d="M4 6h16M4 12h16M4 18h16" /></>,
  close: <><path d="m6 6 12 12M18 6 6 18" /></>,
  arrow: <><path d="M4 12h15M13 6l6 6-6 6" /></>,
  chevron: <path d="m7 10 5 5 5-5" />,
  shield: <><path d="M12 3 19 6v5c0 4.4-2.9 7.7-7 10-4.1-2.3-7-5.6-7-10V6z" /><path d="M9 12h6" /></>,
  activity: <><path d="M3 12h4l2-6 4 12 3-8 2 4h3" /></>,
  clock: <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3.5 2" /></>,
  inbox: <><path d="M4 4h16v16H4z" /><path d="M4 13h4l1.5 2h5L16 13h4" /></>,
};

export function Icon({ name, className = "h-4 w-4" }: { name: IconName; className?: string }) {
  return <svg aria-hidden="true" focusable="false" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.85"
    strokeLinecap="round" strokeLinejoin="round" className={className}>{SHAPES[name]}</svg>;
}
