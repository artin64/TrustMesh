import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Badge, handoverTone, type Tone } from "../components/badges";
import { Icon } from "../components/Icon";
import { TrustmeshHeroArt } from "../components/TrustmeshHeroArt";
import { QueryState, cx } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtDate, humanize } from "../lib/format";
import type { DashboardData } from "../lib/types";

const PENDING_REGISTRY = ["pending", "submitting", "retry_scheduled", "submitted"];
const HANDOVER_STATES = ["draft", "pending_registry", "pending_acknowledgment", "receipt_pending_registry", "accepted", "rejected", "verification_incomplete", "revoked"];

function SectionHeading({ id, title, detail, to, linkLabel }: { id: string; title: string; detail?: string; to?: string; linkLabel?: string }) {
  return <header className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.08] px-5 py-4 sm:px-6">
    <div className="min-w-0"><h2 id={id} className="text-lg font-semibold leading-snug text-white">{title}</h2>{detail && <p className="mt-1 text-sm leading-5 text-ink-300">{detail}</p>}</div>
    {to && <Link to={to} className="inline-flex min-h-11 shrink-0 items-center gap-1.5 rounded-md px-2.5 text-sm font-medium text-[#b9d9c5] transition hover:bg-white/[.05] hover:text-white focus-visible:outline-signal">{linkLabel ?? "View details"}<Icon name="arrow" className="h-4 w-4" /></Link>}
  </header>;
}

function registryTone(data: DashboardData["registry"]): Tone {
  if (data.round_trip_verified) return "ok";
  if (data.mode === "misconfigured") return "bad";
  if (data.mode === "configured") return "warn";
  return "neutral";
}

function registryLabel(data: DashboardData["registry"]): string {
  if (data.round_trip_verified) return "Read-back recorded";
  if (data.mode === "misconfigured") return "Configuration issue";
  if (data.mode === "configured") return "Endpoint configured";
  return "Not configured";
}

export default function Dashboard() {
  const q = useQuery({ queryKey: ["dashboard"], queryFn: () => api.get<DashboardData>("/dashboard") });
  const { can } = useAuth();

  return <QueryState query={q}>
    {(data) => {
      const pendingWrites = PENDING_REGISTRY.reduce((total, status) => total + (data.registry.counts[status] ?? 0), 0);
      const verifiedExchanges = data.handovers.by_status.accepted ?? 0;
      const inProgressExchanges = ["pending_registry", "pending_acknowledgment", "receipt_pending_registry"]
        .reduce((total, status) => total + (data.handovers.by_status[status] ?? 0), 0);
      const failedWrites = data.evidence.registration_failed;
      const handoverRows = HANDOVER_STATES.map((status) => ({ status, count: data.handovers.by_status[status] ?? 0 })).filter((row) => row.count > 0);
      const headerRegistryTone = registryTone(data.registry);
      const headerRegistryLabel = registryLabel(data.registry);
      const createHref = can("evidence:upload") ? "/capsules" : can("handover:read") ? "/handovers" : "/verify";
      const acknowledgmentDetail = [
        data.pending_acknowledgments.incidents ? data.pending_acknowledgments.incidents + " incident acknowledgment" + (data.pending_acknowledgments.incidents === 1 ? "" : "s") : "",
        data.pending_acknowledgments.evidence ? data.pending_acknowledgments.evidence + " evidence acknowledgment" + (data.pending_acknowledgments.evidence === 1 ? "" : "s") : "",
      ].filter(Boolean).join(" · ");
      const acknowledgmentDescription = acknowledgmentDetail
        ? acknowledgmentDetail + (data.pending_acknowledgments.total === 1 ? " needs review." : " need review.")
        : "Review the queue for outstanding incident or evidence decisions.";
      const attentionItems = [
        ...(data.handovers.awaiting_receiver ? [{ title: "Incoming handovers need your decision", detail: "Verify the received evidence, then accept or reject each handover.", action: "Review handovers", count: data.handovers.awaiting_receiver, href: "/handovers", tone: "warn" as const }] : []),
        ...(data.pending_acknowledgments.total ? [{ title: "Incident and evidence acknowledgments", detail: acknowledgmentDescription, action: "Review acknowledgments", count: data.pending_acknowledgments.total, href: "/acknowledgments", tone: "warn" as const }] : []),
        ...(failedWrites ? [{ title: "Registry writes failed", detail: "Review the Registry error before retrying; registration is not verified.", action: "Inspect Registry", count: failedWrites, href: "/integration", tone: "bad" as const }] : []),
        ...(!failedWrites && pendingWrites ? [{ title: "Registry writes in progress", detail: "Registration or exact read-back is still pending.", action: "View Registry status", count: pendingWrites, href: "/integration", tone: "warn" as const }] : []),
      ];
      const readbackSummary = data.registry.mode === "misconfigured" ? "Review the Registry endpoint and RPC settings."
        : data.registry.mode === "not_configured" ? "This deployment has no external Registry read-back."
          : data.registry.round_trip_verified ? "A successful Registry and chain read-back is recorded for this deployment."
            : "The endpoint is configured; a successful end-to-end read-back is not recorded yet.";

      return <div className="dashboard-view space-y-5 sm:space-y-6" data-testid="trustmesh-overview">
        <header className="overview-hero" aria-labelledby="overview-title">
          <TrustmeshHeroArt />
          <div className="overview-hero-layout">
            <div className="overview-hero-copy">
              <div className="overview-hero-heading">
                <p className="overview-hero-kicker"><span aria-hidden="true" />Cybersecurity evidence · cross-organization exchange</p>
                <h1 id="overview-title" className="overview-hero-title">Proof of <span>Exchange</span></h1>
                <p className="overview-hero-tagline">Commit the evidence. Verify the receipt.</p>
                <p className="overview-hero-description">A signed record of what one organization sent, what the receiver checked and decided, and which exact Registry versions an independent auditor can inspect.</p>
              </div>
              <div className="overview-hero-actions">
                <Link to={createHref} className="overview-hero-cta"><Icon name={can("evidence:upload") ? "capsules" : "handovers"} className="h-[18px] w-[18px]" />{can("evidence:upload") ? "Prepare an exchange" : can("handover:read") ? "Review signed handovers" : "Verify evidence"}<Icon name="arrow" className="h-4 w-4" /></Link>
                {can("handover:read") && <Link to="/handovers" className="overview-hero-secondary">Open signed handovers<Icon name="arrow" className="h-4 w-4" /></Link>}
              </div>
            </div>
            <aside className="overview-trust-card" aria-label="Compellio trust anchor status">
              <div className="overview-trust-heading"><span className="overview-trust-symbol"><Icon name="registry" className="h-5 w-5" /></span><div><p className="section-eyebrow">Trust anchor</p><h2>Compellio Registry</h2></div></div>
              <div className="overview-trust-state"><span aria-hidden="true" className={cx("overview-trust-dot", headerRegistryTone === "ok" ? "is-ok" : headerRegistryTone === "bad" ? "is-bad" : headerRegistryTone === "warn" ? "is-warn" : "is-neutral")} /><span>{headerRegistryLabel}</span></div>
              <dl className="overview-trust-details">
                <div><dt>Chain RPC</dt><dd>{data.registry.blockchain_configured ? "Configured" : "Not configured"}</dd></div>
                <div><dt>Last successful read-back</dt><dd>{data.registry.last_readback_verified_at ? fmtDate(data.registry.last_readback_verified_at) : "Not recorded"}</dd></div>
              </dl>
              <p className="overview-trust-note">Each exchange still requires its own exact-version and checksum checks.</p>
            </aside>
          </div>
        </header>

        <section aria-label="Items requiring attention">
          {attentionItems.length ? <ul className="divide-y divide-white/[.07] rounded-xl border border-white/[.09] bg-[#10191e] px-4 sm:px-5">
            {attentionItems.map((item) => <li key={item.title} className="dashboard-attention-item">
              <span className={cx("dashboard-attention-icon", item.tone === "bad" ? "bg-[#e38383]/[.09] text-[#e59a9a]" : "bg-[#dfbd74]/[.09] text-[#dfc584]")}><Icon name={item.tone === "bad" ? "activity" : "handovers"} className="h-4 w-4" /></span>
              <div className="dashboard-attention-copy"><p className="text-sm font-semibold text-white">{item.title}</p><p className="text-sm leading-5 text-ink-300">{item.detail}</p></div>
              <Badge tone={item.tone} className="dashboard-attention-count">{item.count}</Badge><Link to={item.href} className="dashboard-attention-link inline-flex min-h-11 items-center rounded-md px-2.5 text-sm font-medium text-[#b9d9c5] hover:bg-white/[.05] hover:text-white focus-visible:outline-signal">{item.action}<Icon name="arrow" className="ml-1 h-4 w-4" /></Link>
            </li>)}
          </ul> : <p className="flex items-center gap-2 px-1 text-sm text-ink-300" role="status"><Icon name="verify" className="h-4 w-4 text-[#87b99b]" />No receiver decisions or Registry work are waiting.</p>}
        </section>

        <section className="exchange-workflow" aria-labelledby="exchange-workflow-title">
          <header className="exchange-workflow-heading">
            <div><p className="section-eyebrow">How it works</p><h2 id="exchange-workflow-title" className="mt-1 text-lg font-semibold text-white">Evidence exchange, step by step</h2></div>
            <p className="text-sm text-ink-300">A process guide; current handover and Registry states are shown below.</p>
          </header>
          <ol className="exchange-workflow-steps">
            <li className="exchange-workflow-step"><span className="exchange-workflow-number">01</span><span><strong>Sender commits</strong><small>Seal the Capsule and sign its exact version.</small></span></li>
            <li className="exchange-workflow-step"><span className="exchange-workflow-number">02</span><span><strong>Registry anchors</strong><small>Read back the Capsule and commitment versions.</small></span></li>
            <li className="exchange-workflow-step"><span className="exchange-workflow-number">03</span><span><strong>Receiver decides</strong><small>Recheck the files, then sign accept or reject.</small></span></li>
            <li className="exchange-workflow-step"><span className="exchange-workflow-number">04</span><span><strong>Auditor rechecks</strong><small>Verify the signed receipt and exact anchors.</small></span></li>
          </ol>
        </section>

        <section className="dashboard-summary grid overflow-hidden rounded-xl border border-white/[.09] bg-[#10191e]" aria-label="Workspace summary">
          <div className="px-4 py-3.5 sm:px-5 sm:py-4"><p className="text-sm font-medium text-ink-300">Signed commitments</p><p className="mt-2 text-[1.75rem] font-semibold leading-none tracking-[-.03em] text-white tabular-nums">{data.handovers.signed_commitments}</p><p className="mt-2 text-sm text-ink-300">Outgoing declarations with sender signatures</p></div>
          <div className="px-4 py-3.5 sm:px-5 sm:py-4"><p className="text-sm font-medium text-ink-300">Awaiting receiver decision</p><p className="mt-2 text-[1.75rem] font-semibold leading-none tracking-[-.03em] text-white tabular-nums">{data.handovers.awaiting_receiver}</p><p className="mt-2 text-sm text-ink-300">Incoming exchanges ready for review</p></div>
          <div className="px-4 py-3.5 sm:px-5 sm:py-4"><p className="text-sm font-medium text-ink-300">Verified exchanges</p><p className="mt-2 text-[1.75rem] font-semibold leading-none tracking-[-.03em] text-white tabular-nums">{verifiedExchanges}</p><p className="mt-2 text-sm text-ink-300">Accepted with required anchors checked</p></div>
          <div className="px-4 py-3.5 sm:px-5 sm:py-4"><p className="text-sm font-medium text-ink-300">Exchange steps in progress</p><p className="mt-2 text-[1.75rem] font-semibold leading-none tracking-[-.03em] text-white tabular-nums">{inProgressExchanges}</p><p className="mt-2 text-sm text-ink-300">Registry or receiver action pending</p></div>
        </section>

        <div className="grid gap-4 xl:grid-cols-12">
          <section className="overflow-hidden rounded-xl border border-white/[.09] bg-[#10191e] xl:col-span-7" aria-labelledby="handover-status-title">
            <SectionHeading id="handover-status-title" title="Handover status" detail="Current counts for the active organization." to="/handovers" linkLabel="All handovers" />
            {handoverRows.length ? <ul className="divide-y divide-white/[.07] px-5 sm:px-6">
              {handoverRows.map(({ status, count }) => <li key={status} data-testid={"handover-status-" + status} data-tone={handoverTone(status)} className="flex min-h-12 items-center justify-between gap-3 py-2.5"><span className="min-w-0 text-sm text-ink-200">{humanize(status)}</span><Badge tone={handoverTone(status)}>{count}</Badge></li>)}
            </ul> : <div className="px-5 py-6 sm:px-6"><p className="text-sm font-semibold text-white">No handovers recorded yet</p><p className="mt-1 text-sm leading-5 text-ink-300">Create a sealed Evidence Capsule to prepare a cross-organization transfer.</p><Link to={createHref} className="mt-2 inline-flex min-h-11 items-center gap-1.5 rounded-md px-2.5 text-sm font-medium text-[#b9d9c5] hover:bg-white/[.05] hover:text-white focus-visible:outline-signal">Start an exchange<Icon name="arrow" className="h-4 w-4" /></Link></div>}
          </section>

          <section className="overflow-hidden rounded-xl border border-white/[.09] bg-[#10191e] xl:col-span-5" aria-labelledby="registry-title">
            <SectionHeading id="registry-title" title="Compellio Registry" detail="External trust anchor and read-back state." to="/integration" linkLabel="Inspect" />
            <div className="space-y-4 p-5 sm:p-6">
              <div className="flex flex-wrap items-center justify-between gap-3"><Badge tone={headerRegistryTone}>{headerRegistryLabel}</Badge><span className="text-sm text-ink-300">RPC {data.registry.blockchain_configured ? "configured" : "not configured"}</span></div>
              <p className="text-sm leading-6 text-ink-300">{readbackSummary}</p>
              <dl className="grid gap-3 border-t border-white/[.08] pt-4 sm:grid-cols-2">
                <div><dt className="text-sm text-ink-300">Last successful read-back</dt><dd className="mt-1 text-sm font-medium text-white">{data.registry.last_readback_verified_at ? fmtDate(data.registry.last_readback_verified_at) : "Not recorded"}</dd></div>
                <div><dt className="text-sm text-ink-300">Pending writes</dt><dd className="mt-1 text-sm font-medium text-white">{pendingWrites}</dd></div>
              </dl>
              {data.registry.endpoint_host && <div className="rounded-lg border border-white/[.08] bg-white/[.025] p-3"><p className="text-sm text-ink-300">Registry endpoint</p><p className="mt-1 break-all font-mono text-sm text-ink-100">{data.registry.endpoint_host}</p></div>}
              {failedWrites > 0 && <p className="text-sm text-[#e59a9a]">{failedWrites} failed Registry write{failedWrites === 1 ? "" : "s"} need review.</p>}
              {data.registry.last_error && <p className="break-words text-sm text-[#e59a9a]">Latest Registry error · <span className="font-mono">{data.registry.last_error.code}</span></p>}
            </div>
          </section>
        </div>

        <section className="overflow-hidden rounded-xl border border-white/[.09] bg-[#10191e]" aria-labelledby="activity-title">
          <SectionHeading id="activity-title" title="Recent exchange activity" detail="Signed commitments, receiver decisions and exchange events." to="/handovers" linkLabel="All handovers" />
          {data.recent_exchange_activity.length ? <ol className="divide-y divide-white/[.07]">
            {data.recent_exchange_activity.slice(0, 5).map((activity) => <li key={activity.id} className="grid min-w-0 gap-1 px-5 py-3.5 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center sm:gap-4 sm:px-6">
              <div className="min-w-0"><p className="break-words text-sm font-medium text-white"><Link className="font-mono text-[#b5d8c2] hover:underline" to={`/incidents/${activity.incident_id}`}>{activity.incident_reference}</Link><span className="mx-1.5 text-ink-600">·</span>{humanize(activity.event_type)}</p><p className="mt-1 break-words text-sm text-ink-300">{activity.organization_name}</p></div>
              <time className="text-left text-sm text-ink-300 sm:text-right" dateTime={activity.created_at}>{fmtDate(activity.created_at)}</time>
            </li>)}
          </ol> : <div className="px-5 py-6 sm:px-6"><p className="text-sm font-semibold text-white">No signed exchange activity yet</p><p className="mt-1 text-sm leading-5 text-ink-300">Create a recipient-specific Capsule to begin a verifiable exchange.</p><Link to={createHref} className="mt-2 inline-flex min-h-11 items-center rounded-md px-2.5 text-sm font-medium text-[#b9d9c5] hover:bg-white/[.05] hover:text-white focus-visible:outline-signal">Prepare an exchange<Icon name="arrow" className="ml-1 h-4 w-4" /></Link></div>}
        </section>

        <p className="px-1 text-sm leading-5 text-ink-300">All counts and states are scoped to the active organization. A configured endpoint or past read-back does not verify every current record.</p>
      </div>;
    }}
  </QueryState>;
}
