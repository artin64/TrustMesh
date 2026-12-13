import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { Alert, Button, Empty, Field, Input, PageHeader, Select, Textarea, cx } from "../components/ui";
import { api } from "../lib/api";
import { fmtDate } from "../lib/format";
import { useAuth } from "../lib/auth";

type SensorMode = "LIVE" | "REPLAY" | "FILE_INGEST" | "SYNTHETIC";
type Sensor = {
  id: string; display_name: string; source_type: string; ingestion_mode: SensorMode;
  state: SensorMode | "DISCONNECTED"; status: "active" | "revoked"; credential_version: number;
  event_count: number; created_at: string; last_seen_at: string | null; revoked_at: string | null;
};
type EventItem = {
  id: string; sensor_id: string; sensor_name: string; source_type: string; ingestion_mode: SensorMode;
  event_type: string; observed_at: string; ingested_at: string; source_digest: string;
  src_ip: string | null; src_port: number | null; dest_ip: string | null; dest_port: number | null;
  protocol: string | null; flow_id: string | null; signature: string | null; signature_id: number | null;
  category: string | null; engine_severity: number | null; source_ref: string | null;
  incidents: { id: string; reference: string; title: string }[];
  preserved_evidence: { version_id: string; sha256: string; size_bytes: number }[];
};
type EventPage = { items: EventItem[]; total: number; page: number; page_size: number };
type SensorPage = { items: Sensor[] };
type IncidentItem = { id: string; reference: string; title: string; status: string; side: string };
type IncidentPage = { items: IncidentItem[]; total: number };
type CapsuleSeal = { id: string; version_number: number; merkle_root: string; registry: { status: string } };
type PreserveResult = { event_id: string; source_digest: string; evidence_digest_matches: boolean; already_preserved: boolean; evidence: { id: string; latest_version: { id: string; sha256: string } } };

const MODES: SensorMode[] = ["LIVE", "REPLAY", "FILE_INGEST", "SYNTHETIC"];
const modeLabel = (mode: string) => mode.replace("FILE_INGEST", "FILE INGEST");
const short = (value: string, n = 12) => `${value.slice(0, n)}…${value.slice(-6)}`;
const endpointFor = (sensor: Sensor) => `/api/telemetry/ingest · Bearer tm_sens_${sensor.id.replace(/-/g, "")}.<one-time secret>`;

function StateMark({ state }: { state: string }) {
  const tone = state === "DISCONNECTED" ? "bg-ink-300" : state === "LIVE" ? "bg-ok" : state === "REPLAY" ? "bg-brand-600" : "bg-warn";
  return <span className="inline-flex items-center gap-2 font-mono text-[12px] font-bold tracking-[0.1em] text-ink-800"><span className={cx("h-2 w-2 rounded-full", tone)} />{modeLabel(state)}</span>;
}

export default function Operations() {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [queryText, setQueryText] = useState("");
  const [eventType, setEventType] = useState("");
  const [sensorName, setSensorName] = useState("");
  const [sensorMode, setSensorMode] = useState<SensorMode>("FILE_INGEST");
  const [issuedCredential, setIssuedCredential] = useState("");
  const [issuedSensorName, setIssuedSensorName] = useState("");
  const [credentialCopyState, setCredentialCopyState] = useState<"copied" | "unavailable" | null>(null);
  const [incidentId, setIncidentId] = useState("");
  const [notice, setNotice] = useState("");
  const [failure, setFailure] = useState("");

  const sensorQuery = useQuery({ queryKey: ["telemetry-sensors"], queryFn: () => api.get<SensorPage>("/telemetry/sensors"), refetchInterval: 10_000 });
  const eventQuery = useQuery({
    queryKey: ["telemetry-events", queryText, eventType],
    queryFn: () => api.get<EventPage>("/telemetry/events", { page: 1, page_size: 50, q: queryText, event_type: eventType }),
    refetchInterval: 5_000,
  });
  const incidentQuery = useQuery({ queryKey: ["incidents", "telemetry-link"], queryFn: () => api.get<IncidentPage>("/incidents", { page: 1, page_size: 100 }) });
  const sensors = sensorQuery.data?.items ?? [];
  const events = eventQuery.data?.items ?? [];
  const incidents = useMemo(() => (incidentQuery.data?.items ?? []).filter((i) => i.side === "reporter" && i.status !== "closed"), [incidentQuery.data]);
  const selected = events.find((e) => e.id === selectedId) ?? events[0] ?? null;
  const rawQuery = useQuery({
    queryKey: ["telemetry-raw", selected?.id],
    queryFn: () => api.getText(`/telemetry/events/${selected!.id}/raw`),
    enabled: !!selected,
    staleTime: 60_000,
  });

  useEffect(() => {
    if (events.length && !events.some((e) => e.id === selectedId)) setSelectedId(events[0].id);
    if (!events.length) setSelectedId(null);
  }, [events, selectedId]);
  useEffect(() => {
    if (!selected) { setIncidentId(""); return; }
    const linked = selected.incidents[0]?.id;
    setIncidentId(linked ?? "");
  }, [selected?.id, selected?.incidents]);

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["telemetry-sensors"] });
    void qc.invalidateQueries({ queryKey: ["telemetry-events"] });
    void qc.invalidateQueries({ queryKey: ["telemetry-raw"] });
  };
  const createSensor = useMutation({
    mutationFn: (payload: { display_name: string; ingestion_mode: SensorMode }) => api.post<Sensor & { credential: string }>("/telemetry/sensors", payload),
    onSuccess: (created) => { setIssuedCredential(created.credential); setIssuedSensorName(created.display_name); setCredentialCopyState(null); setSensorName(""); setFailure(""); refresh(); },
    onError: (error) => setFailure(error.message),
  });
  const rotateSensor = useMutation({
    mutationFn: (sensor: Sensor) => api.post<Sensor & { credential: string }>(`/telemetry/sensors/${sensor.id}/rotate-credential`),
    onSuccess: (rotated) => { setIssuedCredential(rotated.credential); setIssuedSensorName(rotated.display_name); setCredentialCopyState(null); setFailure(""); refresh(); },
    onError: (error) => setFailure(error.message),
  });
  const revokeSensor = useMutation({
    mutationFn: (sensor: Sensor) => api.post<Sensor>(`/telemetry/sensors/${sensor.id}/revoke`),
    onSuccess: (sensor) => { setNotice(`${sensor.display_name} revoked. Its credential no longer authenticates.`); setFailure(""); refresh(); },
    onError: (error) => setFailure(error.message),
  });
  const linkIncident = useMutation({
    mutationFn: () => api.post<EventItem>(`/telemetry/events/${selected!.id}/incidents`, { incident_id: incidentId }),
    onSuccess: () => { setNotice("Observation linked to the incident timeline."); setFailure(""); refresh(); },
    onError: (error) => setFailure(error.message),
  });
  const preserve = useMutation({
    mutationFn: () => api.post<PreserveResult>(`/telemetry/events/${selected!.id}/preserve`, { incident_id: incidentId }),
    onSuccess: (result) => { setNotice(result.already_preserved ? "This source record was already preserved." : "Original EVE bytes saved as an immutable Evidence version."); setFailure(""); refresh(); },
    onError: (error) => setFailure(error.message),
  });
  const [sealed, setSealed] = useState<CapsuleSeal | null>(null);
  const sealCapsule = useMutation({
    mutationFn: async () => {
      if (!selected || !incidentId) throw new Error("Select an incident first.");
      const preserved = await api.post<PreserveResult>(`/telemetry/events/${selected.id}/preserve`, { incident_id: incidentId });
      const capsule = await api.post<{ id: string }>(`/incidents/${incidentId}/capsules`, {
        title: `Network observation ${selected.id.slice(0, 8)}`,
        description: `Evidence Capsule for authenticated ${selected.ingestion_mode.toLowerCase()} Suricata EVE observation ${selected.id}.`,
      });
      await api.post(`/capsules/${capsule.id}/items`, { evidence_version_id: preserved.evidence.latest_version.id });
      return api.post<CapsuleSeal>(`/capsules/${capsule.id}/seal`);
    },
    onSuccess: (result) => { setSealed(result); setNotice(`Capsule v${result.version_number} sealed. Registry status: ${result.registry.status}.`); setFailure(""); refresh(); },
    onError: (error) => setFailure(error.message),
  });

  const activeCount = sensors.filter((s) => s.status === "active" && s.state !== "DISCONNECTED").length;
  const alertCount = events.filter((e) => e.event_type === "alert").length;
  const linkedCount = events.filter((e) => e.incidents.length > 0).length;
  const linkedToSelected = !!selected && !!incidentId && selected.incidents.some((i) => i.id === incidentId);
  const preservedForSelected = !!selected && selected.preserved_evidence.length > 0;

  function submitSensor(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(""); setFailure("");
    createSensor.mutate({ display_name: sensorName.trim(), ingestion_mode: sensorMode });
  }

  async function copyIssuedCredential() {
    try {
      if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(issuedCredential);
      setCredentialCopyState("copied");
    } catch {
      setCredentialCopyState("unavailable");
    }
  }

  return <div className="space-y-5" data-testid="operations-console">
    <PageHeader title="Operations" eyebrow="DETECT · INVESTIGATE · PRESERVE · PROVE"
      subtitle="Authenticated Suricata EVE observations enter an append-only record, then move through the existing incident and evidence chain. A network observation is not a confirmed compromise." 
      actions={<Button variant="secondary" onClick={refresh}>Refresh feed</Button>} />

    <section className="grid grid-cols-2 border-y border-paper-edge bg-white sm:grid-cols-4" aria-label="Observed operational state">
      <div className="border-r border-paper-edge px-3 py-3 sm:px-4"><p className="text-[11px] font-bold uppercase tracking-[.15em] text-mute">Recently connected sensors</p><p className="mt-1 font-mono text-2xl font-semibold text-ink-900">{activeCount}<span className="ml-2 text-xs font-normal text-mute">of {sensors.length} · last 3 min</span></p></div>
      <div className="border-paper-edge px-3 py-3 sm:border-r sm:px-4"><p className="text-[11px] font-bold uppercase tracking-[.15em] text-mute">Current page</p><p className="mt-1 font-mono text-2xl font-semibold text-ink-900">{events.length}<span className="ml-2 text-xs font-normal text-mute">records</span></p></div>
      <div className="border-r border-t border-paper-edge px-3 py-3 sm:border-r-0 sm:border-t-0 sm:px-4"><p className="text-[11px] font-bold uppercase tracking-[.15em] text-mute">Alert records</p><p className="mt-1 font-mono text-2xl font-semibold text-ink-900">{alertCount}<span className="ml-2 text-xs font-normal text-mute">of {eventQuery.data?.total ?? 0} total</span></p></div>
      <div className="border-t border-paper-edge px-3 py-3 sm:border-t-0 sm:px-4"><p className="text-[11px] font-bold uppercase tracking-[.15em] text-mute">Linked to cases</p><p className="mt-1 font-mono text-2xl font-semibold text-ink-900">{linkedCount}<span className="ml-2 text-xs font-normal text-mute">records</span></p></div>
    </section>

    {(failure || notice) && <Alert kind={failure ? "error" : "success"}>{failure || notice}</Alert>}

    <section className="grid gap-5 xl:grid-cols-[minmax(0,1.45fr)_minmax(310px,.75fr)]">
      <div className="min-w-0 border border-paper-edge bg-white">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-paper-edge px-4 py-3 sm:px-5">
          <div><p className="text-[11px] font-bold uppercase tracking-[.16em] text-mute">Authenticated intake · refresh every 5s</p><h2 className="mt-1 text-sm font-semibold text-ink-900">EVE observation stream</h2></div>
          <div className="flex w-full flex-wrap gap-2 sm:w-auto">
            <Input aria-label="Search events" placeholder="IP, signature, flow ID" className="min-w-0 flex-1 sm:w-52" value={queryText} onChange={(e) => setQueryText(e.target.value)} />
            <Select aria-label="Filter event type" className="w-auto min-w-32" value={eventType} onChange={(e) => setEventType(e.target.value)}>
              <option value="">All event types</option><option value="alert">Alert</option><option value="flow">Flow</option><option value="fileinfo">File info</option><option value="anomaly">Anomaly</option>
            </Select>
          </div>
        </header>
        {eventQuery.isError ? <div className="p-4"><Alert kind="error">{eventQuery.error.message}</Alert></div> : events.length === 0 ?
          <div className="p-4 sm:p-5"><Empty title="No EVE records ingested" hint="Register a Suricata sensor and send authenticated EVE JSON/NDJSON. This stream never fills itself with sample threats." /></div> :
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-xs">
              <thead className="bg-paper-deep text-[11px] uppercase tracking-[.13em] text-mute"><tr><th className="px-3 py-2.5 font-bold">Observed · received</th><th className="px-3 py-2.5 font-bold">Sensor / mode</th><th className="px-3 py-2.5 font-bold">Source → destination</th><th className="px-3 py-2.5 font-bold">Detection engine record</th><th className="px-3 py-2.5 font-bold">Case</th></tr></thead>
              <tbody className="divide-y divide-paper-edge">
                {events.map((event) => <tr key={event.id} className={cx("cursor-pointer align-top hover:bg-paper-deep/60", selected?.id === event.id && "bg-signal/10")} onClick={() => { setSelectedId(event.id); setSealed(null); setNotice(""); }} tabIndex={0} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSelectedId(event.id); } }} aria-selected={selected?.id === event.id}>
                  <td className="px-3 py-3"><p className="font-mono text-ink-800">{fmtDate(event.observed_at)}</p><p className="mt-1 text-[12px] text-mute">received {fmtDate(event.ingested_at)}</p></td>
                  <td className="px-3 py-3"><p className="font-medium text-ink-900">{event.sensor_name}</p><p className="mt-1"><StateMark state={event.ingestion_mode} /></p></td>
                  <td className="px-3 py-3 font-mono text-[11px] text-ink-700"><p>{event.src_ip ?? "—"}{event.src_port === null ? "" : `:${event.src_port}`}</p><p className="my-1 text-mute">↓ {event.protocol ?? "?"}</p><p>{event.dest_ip ?? "—"}{event.dest_port === null ? "" : `:${event.dest_port}`}</p></td>
                  <td className="max-w-[250px] px-3 py-3"><p className="font-semibold text-ink-900">{event.event_type}{event.signature_id === null ? "" : ` · SID ${event.signature_id}`}</p><p className="mt-1 truncate text-ink-700">{event.signature ?? event.category ?? "No alert signature in this record"}</p>{event.engine_severity !== null && <p className="mt-1 text-[12px] text-mute">Suricata engine severity {event.engine_severity} · raw engine value</p>}</td>
                  <td className="px-3 py-3">{event.incidents.length ? <span className="font-mono font-semibold text-brand-700">{event.incidents.map((i) => i.reference).join(", ")}</span> : <span className="text-mute">Unlinked</span>}{event.preserved_evidence.length > 0 && <p className="mt-1 text-[12px] font-semibold text-ok">Evidence preserved</p>}</td>
                </tr>)}
              </tbody>
            </table>
          </div>}
        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-paper-edge px-4 py-2.5 text-[12px] text-mute"><span>Showing {events.length} of {eventQuery.data?.total ?? 0} organization-scoped records</span><span>Ordered by server receive time · source timestamps are not trusted</span></footer>
      </div>

      <aside className="min-w-0 space-y-5">
        <section className="border border-paper-edge bg-white">
          <header className="flex items-center justify-between border-b border-paper-edge px-4 py-3"><div><p className="text-[11px] font-bold uppercase tracking-[.16em] text-mute">Trust boundary</p><h2 className="mt-1 text-sm font-semibold text-ink-900">Sensor health</h2></div><span className="font-mono text-[12px] text-mute">3 min stale → disconnected</span></header>
          <div className="divide-y divide-paper-edge">
            {sensorQuery.isError && <div className="p-4"><Alert kind="error">{sensorQuery.error.message}</Alert></div>}
            {!sensorQuery.isLoading && sensors.length === 0 && <p className="px-4 py-5 text-sm text-mute">No sensors registered for this organization.</p>}
            {sensors.map((sensor) => <div key={sensor.id} className="space-y-2 px-4 py-3">
              <div className="flex flex-wrap items-center justify-between gap-2"><p className="min-w-0 truncate text-sm font-semibold text-ink-900">{sensor.display_name}</p><StateMark state={sensor.state} /></div>
              <p className="break-all font-mono text-[12px] text-mute">{endpointFor(sensor)}</p>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-mute"><span>{sensor.event_count} unique records · key v{sensor.credential_version}</span><span>{sensor.last_seen_at ? `last authenticated ${fmtDate(sensor.last_seen_at)}` : "no authenticated contact yet"}</span></div>
              {can("telemetry:manage") && sensor.status === "active" && <div className="flex flex-wrap gap-2 pt-1"><Button className="min-h-10 px-3 text-[12px]" variant="secondary" onClick={() => rotateSensor.mutate(sensor)} loading={rotateSensor.isPending}>Rotate key</Button><Button className="min-h-10 px-3 text-[12px]" variant="danger" onClick={() => { if (window.confirm(`Revoke ${sensor.display_name}? Its current credential will stop working.`)) revokeSensor.mutate(sensor); }} loading={revokeSensor.isPending}>Revoke</Button></div>}
              {sensor.status === "revoked" && <p className="text-[12px] font-bold text-bad">REVOKED · ingestion denied</p>}
            </div>)}
          </div>
          {can("telemetry:manage") && <div className="border-t border-paper-edge bg-paper-deep/40 p-4">
            <p className="mb-3 text-[12px] font-bold uppercase tracking-[.14em] text-ink-700">Register a Suricata source</p>
            <form className="space-y-3" onSubmit={submitSensor}>
              <Field label="Sensor name" htmlFor="sensor-name"><Input id="sensor-name" required minLength={3} maxLength={120} placeholder="IR edge sensor · east" value={sensorName} onChange={(e) => setSensorName(e.target.value)} /></Field>
              <Field label="Source mode" htmlFor="sensor-mode" hint="Operator-declared. TrustMesh authenticates the credential, not the Suricata process or network capture."><Select id="sensor-mode" value={sensorMode} onChange={(e) => setSensorMode(e.target.value as SensorMode)}>{MODES.map((mode) => <option key={mode} value={mode}>{modeLabel(mode)}</option>)}</Select></Field>
              <Button type="submit" loading={createSensor.isPending} disabled={sensorName.trim().length < 3}>Issue one-time sensor credential</Button>
            </form>
          </div>}
        </section>

        <section className="border border-paper-edge bg-white">
          <header className="border-b border-paper-edge px-4 py-3"><p className="text-[11px] font-bold uppercase tracking-[.16em] text-mute">Selected observation</p><h2 className="mt-1 text-sm font-semibold text-ink-900">Investigation context</h2></header>
          {!selected ? <p className="p-4 text-sm text-mute">Select an observation to inspect source integrity and move it into the existing case workflow.</p> : <div className="space-y-4 p-4">
            <div className="grid grid-cols-2 gap-3 text-xs"><div><p className="text-[11px] font-bold uppercase tracking-wide text-mute">Event type</p><p className="mt-1 font-mono text-ink-900">{selected.event_type}</p></div><div><p className="text-[11px] font-bold uppercase tracking-wide text-mute">Flow ID</p><p className="mt-1 break-all font-mono text-ink-900">{selected.flow_id ?? "—"}</p></div><div><p className="text-[11px] font-bold uppercase tracking-wide text-mute">SID / category</p><p className="mt-1 break-words text-ink-900">{selected.signature_id ?? "—"} · {selected.category ?? "—"}</p></div><div><p className="text-[11px] font-bold uppercase tracking-wide text-mute">Sensor mode</p><StateMark state={selected.ingestion_mode} /></div></div>
            <div className="border-y border-paper-edge py-3"><p className="text-[11px] font-bold uppercase tracking-wide text-mute">SHA-256 of original record bytes</p><p className="mt-1 break-all font-mono text-[12px] text-ink-800">{selected.source_digest}</p><p className="mt-1 text-[12px] text-mute">Raw source is immutable in the database. This digest proves byte consistency, not capture truth or sensor attestation.</p></div>
            <div><p className="mb-1 text-[11px] font-bold uppercase tracking-wide text-mute">Original record · safely rendered as text</p>{rawQuery.isError ? <Alert kind="error">{rawQuery.error.message}</Alert> : <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all border border-paper-edge bg-ink-950 p-3 font-mono text-[12px] leading-5 text-ink-100">{rawQuery.data ?? "Loading source record…"}</pre>}</div>
            <div className="space-y-3 border-t border-paper-edge pt-3">
              <Field label="Link to a reporting incident" htmlFor="event-incident"><Select id="event-incident" value={incidentId} onChange={(e) => setIncidentId(e.target.value)}><option value="">Choose incident…</option>{incidents.map((i) => <option key={i.id} value={i.id}>{i.reference} · {i.title}</option>)}</Select></Field>
              <div className="flex flex-wrap gap-2">
                <Button variant="secondary" disabled={!incidentId || linkedToSelected || linkIncident.isPending} loading={linkIncident.isPending} onClick={() => linkIncident.mutate()}>Link observation</Button>
                {can("evidence:upload") && <Button variant="secondary" disabled={!incidentId || !linkedToSelected || preserve.isPending || preservedForSelected} loading={preserve.isPending} onClick={() => preserve.mutate()}>Preserve original bytes</Button>}
              </div>
              {preservedForSelected && <p className="break-all text-[12px] font-semibold text-ok">Evidence version SHA-256: {selected.preserved_evidence[0].sha256} · {selected.preserved_evidence[0].sha256 === selected.source_digest ? "MATCH" : "MISMATCH"}</p>}
              {can("evidence:upload") && linkedToSelected && <Button className="w-full" disabled={!preservedForSelected || sealCapsule.isPending} loading={sealCapsule.isPending} onClick={() => { if (window.confirm("Create and seal an immutable Evidence Capsule for this preserved observation? The sealed version cannot be edited.")) sealCapsule.mutate(); }}>Create and seal Evidence Capsule</Button>}
              {sealed && <div className="space-y-2 border-l-2 border-signal pl-3 text-[12px]"><p className="font-bold uppercase tracking-wide text-ink-800">Sealed · Capsule v{sealed.version_number}</p><p className="break-all font-mono text-mute">Merkle Root · {sealed.merkle_root}</p><p className="text-mute">Registry · {sealed.registry.status.toUpperCase()} {sealed.registry.status === "pending" ? "· live read-back not yet verified" : ""}</p><Link className="font-semibold text-brand-700 underline" to="/capsules">Open Capsule records →</Link></div>}
              <p className="text-[12px] leading-4 text-mute">No automated firewall, process termination, endpoint isolation or account disabling is performed.</p>
            </div>
          </div>}
        </section>
      </aside>
    </section>

    {issuedCredential && <div className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/70 p-4" role="dialog" aria-modal="true" aria-labelledby="credential-title">
      <div className="w-full max-w-xl border border-paper-edge bg-white p-5 shadow-xl sm:p-7">
        <p className="text-[12px] font-bold uppercase tracking-[.16em] text-warn">Credential shown once</p><h2 id="credential-title" className="mt-2 text-xl font-semibold text-ink-950">{issuedSensorName}</h2>
        <p className="mt-2 text-sm leading-6 text-mute">Copy this token into your protected Suricata shipper environment now. TrustMesh stores only a one-way digest; closing this window cannot recover the token.</p>
        <Textarea autoFocus aria-label="One-time sensor credential" aria-describedby="credential-copy-help" readOnly rows={3} className="mt-4 break-all font-mono text-xs" value={issuedCredential} />
        <p id="credential-copy-help" className="mt-2 text-xs text-mute">If clipboard access is unavailable, select the token above and copy it manually before closing.</p>
        {credentialCopyState && <p role="status" aria-live="polite" className={`mt-2 text-xs ${credentialCopyState === "copied" ? "text-ok" : "text-warn"}`}>{credentialCopyState === "copied" ? "Credential copied. Store it in the protected shipper environment." : "Clipboard unavailable. Select the token above and copy it manually."}</p>}
        <div className="mt-4 flex flex-wrap justify-end gap-2"><Button variant="secondary" onClick={() => void copyIssuedCredential()}>Copy credential</Button><Button onClick={() => { setIssuedCredential(""); setIssuedSensorName(""); setCredentialCopyState(null); createSensor.reset(); rotateSensor.reset(); }}>I saved it securely</Button></div>
      </div>
    </div>}
  </div>;
}
