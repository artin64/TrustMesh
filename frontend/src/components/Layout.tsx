import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Suspense } from "react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, NavLink, Outlet, useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtDate } from "../lib/format";
import type { NotificationItem, Session } from "../lib/types";
import { Button, Loading, Select, cx } from "./ui";
import { Icon, type IconName } from "./Icon";
import { TrustmeshBrand, TrustmeshMark } from "./TrustmeshBrand";

type NavItem = { section: string; to: string; label: string; icon: IconName; end?: boolean; perm?: string };
const NAV: NavItem[] = [
  { section: "Workspace", to: "/overview", label: "Overview", icon: "overview", end: true },
  { section: "Proof of exchange", to: "/handovers", label: "Signed handovers", icon: "handovers", perm: "handover:read" },
  { section: "Proof of exchange", to: "/verify", label: "Document verification", icon: "verify", perm: "evidence:verify" },
  { section: "Proof of exchange", to: "/acknowledgments", label: "Acknowledgments", icon: "acknowledgments", perm: "ack:read" },
  { section: "Investigation", to: "/incidents", label: "Incidents", icon: "incidents", perm: "incident:read" },
  { section: "Investigation", to: "/evidence", label: "Evidence", icon: "evidence", perm: "evidence:read" },
  { section: "Investigation", to: "/capsules", label: "Evidence Capsules", icon: "capsules", perm: "evidence:read" },
  { section: "Operations", to: "/operations", label: "Defensive operations", icon: "operations", perm: "telemetry:read" },
  { section: "Trust & audit", to: "/integration", label: "Registry connection", icon: "registry", perm: "integration:read" },
  { section: "Trust & audit", to: "/audit", label: "Audit timeline", icon: "audit", perm: "audit:read" },
  { section: "Administration", to: "/members", label: "Members", icon: "members", perm: "member:read" },
  { section: "Administration", to: "/settings", label: "Settings", icon: "settings" },
];
const NAV_SECTIONS = ["Workspace", "Proof of exchange", "Investigation", "Operations", "Trust & audit", "Administration"];

function Brand({ onNavigate }: { onNavigate: () => void }) {
  return <Link to="/overview" onClick={onNavigate} className="flex min-h-[92px] items-center border-b border-white/[.07] px-5 py-4 focus-visible:outline-signal">
    <TrustmeshBrand compact />
  </Link>;
}

function WorkspaceJump({ items }: { items: NavItem[] }) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const openRef = useRef(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  openRef.current = open;
  const filtered = useMemo(() => {
    const q = query.trim().toLocaleLowerCase();
    return items.filter((item) => !q || `${item.section} ${item.label}`.toLocaleLowerCase().includes(q));
  }, [items, query]);
  const close = () => { setOpen(false); triggerRef.current?.focus(); };

  useEffect(() => {
    const onShortcut = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setQuery("");
        if (openRef.current) close();
        else setOpen(true);
      }
    };
    window.addEventListener("keydown", onShortcut);
    return () => window.removeEventListener("keydown", onShortcut);
  }, []);
  useEffect(() => { if (open) inputRef.current?.focus(); }, [open]);
  useEffect(() => {
    if (!open) return;
    const onDialogKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault(); setOpen(false); triggerRef.current?.focus();
      }
      if (event.key !== "Tab") return;
      const dialog = inputRef.current?.closest('[role="dialog"]');
      const focusable = dialog?.querySelectorAll<HTMLElement>('a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])');
      if (!focusable?.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", onDialogKeyDown);
    return () => document.removeEventListener("keydown", onDialogKeyDown);
  }, [open]);

  return <>
    <button ref={triggerRef} type="button" onClick={() => { setQuery(""); setOpen(true); }}
      aria-label="Open page and workflow search"
      className="group flex h-10 w-full max-w-[min(42rem,100%)] items-center gap-3 rounded-xl border border-white/[.09] bg-white/[.035] px-3.5 text-left text-sm text-ink-300 transition hover:border-white/20 hover:bg-white/[.06] focus-visible:outline-signal">
      <Icon name="search" className="h-[17px] w-[17px] text-ink-300" />
      <span className="flex-1 truncate">Find a page or workflow…</span>
      <kbd className="hidden rounded-md border border-white/10 bg-black/20 px-1.5 py-0.5 font-mono text-[12px] text-ink-300 sm:inline">Ctrl K</kbd>
    </button>
    {open && <div className="fixed inset-0 z-[70] flex items-start justify-center bg-[#02070a]/75 px-4 pt-[min(15vh,8rem)] backdrop-blur-sm" onMouseDown={close}>
      <section role="dialog" aria-modal="true" aria-labelledby="workspace-jump-title" onMouseDown={(event) => event.stopPropagation()}
        className="w-full max-w-xl overflow-hidden rounded-2xl border border-white/10 bg-[#0d1820] shadow-[0_28px_100px_rgba(0,0,0,.7)]">
        <h2 id="workspace-jump-title" className="sr-only">Find a page or workflow</h2>
        <div className="flex items-center gap-3 border-b border-white/[.08] px-4">
          <Icon name="search" className="h-5 w-5 shrink-0 text-signal" />
          <input ref={inputRef} value={query} onChange={(event) => setQuery(event.target.value)}
            placeholder="Search pages and workflows…" aria-label="Search pages and workflows"
            className="h-14 min-w-0 flex-1 bg-transparent text-sm text-white outline-none placeholder:text-ink-300" />
          <button type="button" onClick={close} aria-label="Close workspace switcher" className="rounded-md p-1.5 text-ink-300 hover:bg-white/10 hover:text-white"><Icon name="close" /></button>
        </div>
        <div className="max-h-[min(60vh,34rem)] overflow-y-auto p-2">
          {filtered.length === 0 ? <p className="px-3 py-8 text-center text-sm text-ink-300">No page or workflow matches that search.</p> : filtered.map((item) => <NavLink key={item.to} to={item.to} onClick={close}
            className="flex items-center gap-3 rounded-xl px-3 py-3 text-sm text-ink-200 transition hover:bg-white/[.07] hover:text-white focus-visible:outline-signal">
            <span className="flex h-9 w-9 items-center justify-center rounded-lg border border-white/[.08] bg-white/[.035] text-signal"><Icon name={item.icon} /></span>
            <span className="min-w-0 flex-1"><span className="block font-medium">{item.label}</span><span className="mt-0.5 block text-xs text-ink-300">{item.section}</span></span>
            <Icon name="arrow" className="h-4 w-4 text-ink-300" />
          </NavLink>)}
        </div>
        <div className="flex items-center justify-between border-t border-white/[.08] px-4 py-2.5 text-[12px] text-ink-300"><span>Only pages allowed for your role appear</span><span>Esc to close</span></div>
      </section>
    </div>}
  </>;
}

function Notifications() {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const q = useQuery({ queryKey: ["notifications"], queryFn: () => api.get<{ items: NotificationItem[]; unread_count: number }>("/notifications"), refetchInterval: 30_000 });
  const readAll = useMutation({ mutationFn: () => api.post("/notifications/read-all"), onSuccess: () => qc.invalidateQueries({ queryKey: ["notifications"] }) });
  const unread = q.data?.unread_count;
  return <div className="relative">
    <Button variant="secondary" onClick={() => setOpen((value) => !value)} aria-expanded={open} aria-label={q.isLoading ? "Notifications, loading" : q.isError ? "Notifications, unavailable" : `Notifications, ${unread ?? 0} unread`}
      className="relative h-10 w-10 min-h-10 rounded-xl border-white/[.09] bg-white/[.035] p-0 text-ink-200 hover:bg-white/[.08]">
      <Icon name="bell" className="h-[18px] w-[18px]" />
      {(unread ?? 0) > 0 && <span className="absolute -right-1 -top-1 flex h-[18px] min-w-[18px] items-center justify-center rounded-full border-2 border-[#0b151c] bg-[#ff6269] px-1 text-[11px] font-bold text-white">{(unread ?? 0) > 99 ? "99+" : unread}</span>}
    </Button>
    {open && <div className="absolute right-0 z-40 mt-3 w-[min(23rem,calc(100vw-2rem))] overflow-hidden rounded-2xl border border-white/10 bg-[#0d1820] shadow-2xl">
      <div className="flex items-center justify-between border-b border-white/[.08] px-4 py-3"><div><h2 className="text-sm font-semibold text-white">Notifications</h2><p className="mt-0.5 text-xs text-ink-300">{q.isLoading ? "Loading count…" : q.isError ? "Count unavailable" : `${unread ?? 0} unread`}</p></div>
        <button type="button" className="text-xs font-semibold text-signal hover:underline disabled:opacity-40" disabled={!unread || readAll.isPending} onClick={() => readAll.mutate()}>Mark all read</button></div>
      {q.isLoading ? <div role="status" className="px-4 py-8 text-center text-sm text-ink-300">Loading notifications…</div> : q.isError ? <div className="px-4 py-5 text-sm text-warn">Notifications could not be loaded. <button type="button" className="underline" onClick={() => void q.refetch()}>Retry</button></div> :
        <ul className="max-h-80 overflow-auto">
          {(q.data?.items ?? []).length === 0 && <li className="px-4 py-8 text-center text-sm text-ink-300">No notifications yet.</li>}
          {(q.data?.items ?? []).map((notification) => <li key={notification.id} className={cx("border-b border-white/[.06] px-4 py-3 text-sm last:border-0", !notification.read_at && "bg-signal/[.045]")}>
            <p className="font-medium text-ink-100">{notification.title}</p>{notification.body && <p className="mt-1 text-xs leading-5 text-ink-300">{notification.body}</p>}
            <p className="mt-1.5 text-[12px] text-ink-300">{fmtDate(notification.created_at)}</p></li>)}
        </ul>}
    </div>}
  </div>;
}

function initials(name: string): string {
  return name.trim().split(/\s+/).slice(0, 2).map((part) => part[0]?.toUpperCase() ?? "").join("") || "TM";
}

export function Layout() {
  const { session, can, signOut, setSession } = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [menu, setMenu] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const menuTriggerRef = useRef<HTMLButtonElement>(null);
  const workspaceContentRef = useRef<HTMLDivElement>(null);
  const sidebarRef = useRef<HTMLElement>(null);
  const navRef = useRef<HTMLElement>(null);
  const closeMobileNav = () => {
    setMenu(false);
    window.requestAnimationFrame(() => {
      if (window.matchMedia("(max-width: 767px)").matches) menuTriggerRef.current?.focus();
    });
  };
  useEffect(() => {
    if (!menu) return;
    navRef.current?.querySelector<HTMLElement>("a[href]")?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closeMobileNav();
        return;
      }
      if (event.key !== "Tab") return;
      const focusable = sidebarRef.current?.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])',
      );
      if (!focusable?.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [menu]);
  useEffect(() => {
    const content = workspaceContentRef.current;
    if (!content) return;
    content.inert = menu;
    return () => { content.inert = false; };
  }, [menu]);
  useEffect(() => {
    if (!menu) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => { document.body.style.overflow = previousOverflow; };
  }, [menu]);
  useEffect(() => {
    if (!accountOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setAccountOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [accountOpen]);
  const switchOrg = useMutation({
    mutationFn: (organizationId: string) => api.post<Session>("/auth/switch-organization", { organization_id: organizationId }),
    onSuccess: async (nextSession) => {
      await qc.cancelQueries();
      qc.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" });
      setSession(nextSession);
      setAccountOpen(false);
      navigate("/overview");
    },
  });
  if (!session?.active_organization) return null;
  const org = session.active_organization;
  const visibleNav = NAV.filter((item) => !item.perm || can(item.perm));
  return <div className="tm-theme min-h-screen bg-paper md:flex">
    {menu && <div aria-hidden="true" className="fixed inset-0 z-30 bg-black/65 md:hidden" onClick={closeMobileNav} />}
    <aside ref={sidebarRef} id="primary-sidebar" role={menu ? "dialog" : undefined} aria-modal={menu || undefined}
      className={cx("tm-sidebar fixed inset-y-0 left-0 z-40 w-[232px] flex-col border-r border-white/[.08] bg-ink-950 transition-transform duration-200 md:sticky md:top-0 md:flex md:h-screen md:translate-x-0", menu ? "flex translate-x-0" : "hidden -translate-x-full")}
      aria-label={menu ? "Mobile navigation" : "Primary navigation"}>
      <div className="relative">
        <Brand onNavigate={closeMobileNav} />
        <Button variant="ghost" className="absolute right-3 top-6 min-h-10 w-10 rounded-lg p-0 text-ink-200 md:hidden"
          onClick={closeMobileNav} aria-label="Close navigation"><Icon name="close" /></Button>
      </div>
      <nav ref={navRef} className="flex-1 space-y-4 overflow-y-auto px-3 pb-4 pt-5" aria-label="Main navigation">
        {NAV_SECTIONS.map((section) => {
          const items = visibleNav.filter((item) => item.section === section);
          if (!items.length) return null;
          return <div key={section}>
            <p className="mb-2 px-3 text-xs font-bold uppercase tracking-[.16em] text-ink-600">{section}</p>
            <div className="space-y-1">{items.map((item) => <NavLink key={item.to} to={item.to} end={item.end} onClick={closeMobileNav}
              className={({ isActive }) => cx("group flex min-h-11 items-center gap-3 rounded-xl px-3 text-sm font-medium transition focus-visible:outline-signal",
                isActive ? "bg-[#17332b] text-[#e4f1e8] ring-1 ring-inset ring-[#6f9e80]/30" : "text-ink-300 hover:bg-white/[.055] hover:text-white")}>
              {({ isActive }) => <><Icon name={item.icon} className={cx("h-5 w-5 shrink-0", isActive ? "text-[#b8ddc5]" : "text-ink-300 group-hover:text-signal")} /><span className="min-w-0 flex-1 truncate">{item.label}</span>{isActive && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#96c7a8]" />}</>}
            </NavLink>)}</div>
          </div>;
        })}
      </nav>
      <div className="border-t border-white/[.07] p-3">
        <div className="rounded-xl border border-white/[.08] bg-white/[.035] p-3">
          <div className="flex items-center gap-2"><span className="flex h-8 w-8 items-center justify-center rounded-lg bg-signal/10 text-signal"><Icon name="shield" className="h-5 w-5" /></span><p className="text-sm font-semibold text-ink-100">Evidence integrity</p></div>
          <p className="mt-2 text-[13px] leading-5 text-ink-300">Trust is based on bytes, signatures and recorded Registry checks.</p>
        </div>
        <p className="px-2 pb-1 pt-3 text-[11px] font-medium tracking-wide text-ink-600">TRUSTMESH · {org.role.replace(/_/g, " ")}</p>
      </div>
    </aside>

    <div ref={workspaceContentRef} data-testid="workspace-main-content" className="min-w-0 flex-1">
      <header className="sticky top-0 z-20 flex min-h-[68px] flex-wrap items-center justify-between gap-3 border-b border-white/[.07] bg-[#081219]/95 px-3 backdrop-blur-xl sm:px-5 xl:px-8">
        <div className="flex min-w-0 items-center gap-3">
          <button ref={menuTriggerRef} type="button" className="inline-flex h-10 w-10 min-h-10 items-center justify-center rounded-xl border border-white/[.09] bg-white/[.035] p-0 text-ink-200 transition-colors hover:bg-white/[.08] focus-visible:outline-signal md:hidden" onClick={() => setMenu(true)} aria-label="Open menu" aria-controls="primary-sidebar" aria-expanded={menu}><Icon name="menu" /></button>
          <Link to="/overview" className="flex items-center gap-2 md:hidden" aria-label="TRUSTMESH overview"><TrustmeshMark className="h-9 w-9" /><span className="hidden text-sm font-extrabold tracking-[.12em] text-white min-[380px]:inline">TRUST<span className="text-signal">MESH</span></span></Link>
          <div className="hidden flex-1 md:block"><WorkspaceJump items={visibleNav} /></div>
          <span className="max-w-[8rem] truncate text-[11px] font-medium text-ink-300 sm:hidden">{org.name}</span>
        </div>
        <div className="ml-auto flex shrink-0 items-center gap-2 sm:gap-3">
          <div className="hidden max-w-[14rem] items-center gap-2 rounded-xl border border-white/[.09] bg-white/[.035] px-2.5 sm:flex">
            <span className="h-2 w-2 shrink-0 rounded-full bg-[#79b98e]" aria-hidden="true" />
            {session.memberships.length > 1 ? <Select aria-label="Active organization" value={org.id} disabled={switchOrg.isPending} className="h-9 min-h-9 border-0 bg-transparent px-1 text-xs text-white focus:border-0"
              onChange={(event) => switchOrg.mutate(event.target.value)}>{session.memberships.map((membership) => <option key={membership.organization_id} value={membership.organization_id}>{membership.organization_name}</option>)}</Select>
              : <span className="truncate py-2 text-xs font-medium text-white" title={org.name}>{org.name}</span>}
          </div>
          <span className="hidden text-[11px] font-semibold uppercase tracking-[.13em] text-ink-300 lg:inline">{org.role.replace(/_/g, " ")}</span>
          <Notifications />
          <div className="relative">
            <button type="button" onClick={() => setAccountOpen((value) => !value)} aria-expanded={accountOpen} aria-label={`Account menu for ${session.user.full_name}`}
              className="flex h-10 w-10 items-center justify-center rounded-full border border-white/[.12] bg-[#17242c] text-xs font-semibold text-ink-100 transition hover:border-signal/50 hover:text-signal focus-visible:outline-signal">
              {initials(session.user.full_name)}
            </button>
            {accountOpen && <div className="absolute right-0 z-40 mt-3 w-64 overflow-hidden rounded-2xl border border-white/10 bg-[#0d1820] shadow-2xl">
              <div className="border-b border-white/[.08] p-4"><p className="truncate text-sm font-semibold text-white">{session.user.full_name}</p><p className="mt-1 truncate text-xs text-ink-300">{session.user.email}</p><p className="mt-2 text-[12px] uppercase tracking-wide text-signal">{org.role.replace(/_/g, " ")}</p></div>
              {session.memberships.length > 1 && <div className="border-b border-white/[.08] p-3"><label htmlFor="mobile-organization-switch" className="mb-1.5 block text-xs font-semibold text-ink-300">Active organization</label><Select id="mobile-organization-switch" aria-label="Active organization" value={org.id} disabled={switchOrg.isPending} className="min-h-10 w-full text-sm"
                onChange={(event) => switchOrg.mutate(event.target.value)}>{session.memberships.map((membership) => <option key={membership.organization_id} value={membership.organization_id}>{membership.organization_name}</option>)}</Select>
                {switchOrg.isError && <p className="mt-2 text-xs text-warn" role="alert">Organization switch failed. Your current workspace is still active.</p>}</div>}
              <div className="p-2"><Link to="/settings" onClick={() => setAccountOpen(false)} className="flex items-center gap-2 rounded-lg px-3 py-2 text-sm text-ink-200 hover:bg-white/[.06]"><Icon name="settings" />Account settings</Link>
                <button type="button" onClick={async () => { setAccountOpen(false); await signOut(); navigate("/login"); }} className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm text-ink-200 hover:bg-white/[.06]"><Icon name="close" />Sign out</button></div>
            </div>}
          </div>
        </div>
      </header>
      <main className="mx-auto w-full max-w-[1640px] px-4 py-5 sm:px-6 sm:py-7 xl:px-9">
        <Suspense fallback={<Loading label="Loading workspace…" />}><Outlet /></Suspense>
      </main>
    </div>
  </div>;
}
