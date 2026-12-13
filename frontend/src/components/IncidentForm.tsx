import { FormEvent, useState } from "react";
import { z } from "zod";
import { api } from "../lib/api";
import { errMsg } from "../lib/format";
import { fieldErrors } from "../lib/forms";
import type { Severity } from "../lib/types";
import { Alert, Button, Field, Input, Select, Textarea } from "./ui";

export interface IncidentFormValue { title: string; description: string; severity: Severity; notified_organization_id: string | null }
const schema = z.object({ title: z.string().trim().min(3, "At least 3 characters.").max(200), description: z.string().max(10000) });

export function IncidentForm({ initial, recipientName, submitLabel, pending, error, onSubmit, onCancel }: {
  initial?: Partial<IncidentFormValue>; recipientName?: string | null; submitLabel: string; pending: boolean; error?: string;
  onSubmit: (v: IncidentFormValue) => void; onCancel?: () => void;
}) {
  const [title, setTitle] = useState(initial?.title ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");
  const [severity, setSeverity] = useState<Severity>(initial?.severity ?? "medium");
  const [recipient, setRecipient] = useState<{ id: string; name: string } | null>(
    initial?.notified_organization_id ? { id: initial.notified_organization_id, name: recipientName ?? "Selected organization" } : null);
  const [slug, setSlug] = useState("");
  const [lookupError, setLookupError] = useState("");
  const [looking, setLooking] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});

  const lookup = async () => {
    setLookupError(""); setLooking(true);
    try { setRecipient(await api.get<{ id: string; name: string }>("/organizations/lookup", { slug: slug.trim() })); setSlug(""); }
    catch (e) { setLookupError(errMsg(e)); } finally { setLooking(false); }
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const parsed = schema.safeParse({ title, description });
    if (!parsed.success) { setErrors(fieldErrors(parsed.error)); return; }
    setErrors({});
    onSubmit({ title: title.trim(), description, severity, notified_organization_id: recipient?.id ?? null });
  };
  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      {error && <Alert kind="error">{error}</Alert>}
      <Field label="Title" htmlFor="inc-title" error={errors.title}><Input id="inc-title" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} /></Field>
      <Field label="Description" htmlFor="inc-desc" error={errors.description} hint="Shared with the notified organization once the incident is reported."><Textarea id="inc-desc" value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Severity" htmlFor="inc-sev">
          <Select id="inc-sev" value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}>
            <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option>
          </Select>
        </Field>
        <Field label="Organization to notify" htmlFor="inc-org" error={lookupError} hint="Enter its exact identifier, then look it up.">
          {recipient ? (
            <div className="flex min-h-[40px] items-center justify-between rounded-md border border-paper-edge bg-paper px-3 text-sm"><strong>{recipient.name}</strong>
              <button type="button" className="text-brand-700 underline" onClick={() => setRecipient(null)}>Change</button></div>
          ) : (
            <div className="flex gap-2"><Input id="inc-org" value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="organization-identifier" />
              <Button variant="secondary" loading={looking} disabled={slug.trim().length < 3} onClick={() => void lookup()}>Look up</Button></div>
          )}
        </Field>
      </div>
      <div className="flex gap-3"><Button type="submit" loading={pending}>{submitLabel}</Button>{onCancel && <Button variant="secondary" onClick={onCancel}>Cancel</Button>}</div>
    </form>
  );
}
