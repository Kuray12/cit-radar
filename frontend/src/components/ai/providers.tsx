"use client";

import { HeartPulse, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { ago, dateTime } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Provider } from "@/lib/types";
import { useMe } from "../shell/me";
import { Button, Check, DataTable, Dialog, Empty, ErrorNote, Field, Input, Loading, Panel, Select, StatusBadge } from "../ui";
import { AI_KEYS, billingLabel, useProviders, type Kind } from "./shared";

function ProviderForm({ provider, kinds, onDone }: { provider: Provider | null; kinds: Kind[]; onDone: () => void }) {
  const { busy, run } = useAction(...AI_KEYS);
  const [f, setF] = useState({ name: provider?.name ?? "", kind: provider?.kind ?? "ollama", endpoint: provider?.endpoint ?? kinds[0]?.endpoint ?? "", billing: provider?.billing ?? kinds[0]?.billing ?? "local", enabled: provider?.enabled ?? true });
  const [key, setKey] = useState("");
  const kind = kinds.find((k) => k.key === f.kind);
  return (
    <form className="space-y-4" onSubmit={(e) => {
      e.preventDefault();
      const body = { ...f, api_key: key || null };
      void run("save", () => (provider ? api("PATCH", `/ai/providers/${provider.id}`, { ...body, kind: undefined }) : api("POST", "/ai/providers", body)), provider ? "Provider saved" : "Provider added and checked").then((ok) => { if (ok) onDone(); });
    }}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Type">{(id) => <Select id={id} className="w-full" disabled={!!provider} value={f.kind} onChange={(e) => { const k = kinds.find((x) => x.key === e.target.value); setF({ ...f, kind: e.target.value, endpoint: k?.endpoint ?? "", billing: k?.billing ?? "external" }); }}>{kinds.map((k) => <option key={k.key} value={k.key}>{k.label}</option>)}</Select>}</Field>
        <Field label="Name">{(id) => <Input id={id} required minLength={2} maxLength={80} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
      </div>
      <Field label="Endpoint" hint={kind?.key === "ollama" ? "For Ollama on the Docker host: http://host.docker.internal:11434" : "Base address, usually ending in /v1"}>{(id) => <Input id={id} type="url" required value={f.endpoint} onChange={(e) => setF({ ...f, endpoint: e.target.value })} />}</Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={f.kind === "openai" ? "API key" : "API key (optional)"} hint={provider?.api_key_hint ? `Stored key: ${provider.api_key_hint}` : "Encrypted on the server and never shown again"}>{(id) => <Input id={id} type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} />}</Field>
        <Field label="Billing" hint="Local usage counts tokens but no API charge">{(id) => <Select id={id} className="w-full" value={f.billing} onChange={(e) => setF({ ...f, billing: e.target.value })}><option value="local">Local</option><option value="external">External API</option></Select>}</Field>
      </div>
      <Check checked={f.enabled} onChange={(enabled) => setF({ ...f, enabled })}>Enabled</Check>
      <Button type="submit" variant="primary" busy={busy === "save"}>{provider ? "Save" : "Add and check"}</Button>
    </form>
  );
}

export function Providers() {
  const { can } = useMe();
  const manage = can("ai.settings.manage");
  const { data, error } = useProviders();
  const { busy, run } = useAction(...AI_KEYS);
  const [form, setForm] = useState<{ provider: Provider | null } | null>(null);
  return (
    <Panel title="AI providers" action={manage && <Button variant="primary" onClick={() => setForm({ provider: null })}><Plus className="size-4" aria-hidden />Add provider</Button>}>
      {error ? <ErrorNote error={error} /> : !data ? <Loading rows={3} /> : !data.items.length ? <Empty title="No AI provider configured">Without one, the assistant and reports still show collected evidence, but no AI analysis.</Empty> : (
        <DataTable rows={data.items} rowKey={(p) => p.id} columns={[
          { key: "n", head: "Provider", cell: (p) => <><span className="font-medium">{p.name}</span><div className="text-xs text-dim">{p.kind_label}</div></> }, { key: "e", head: "Endpoint", className: "break-all min-w-40", cell: (p) => p.endpoint },
          { key: "s", head: "Connection", className: "max-w-64", cell: (p) => <><StatusBadge value={p.status} />{p.last_error && <div className="mt-1 text-xs break-words text-soft">{p.last_error}</div>}</> },
          { key: "a", head: "Authentication", cell: (p) => ({ configured: `Key ${p.api_key_hint}`, missing: "Key required" })[p.auth_status] ?? "No key set" }, { key: "b", head: "Billing", cell: (p) => billingLabel(p.billing) },
          { key: "c", head: "Last health check", className: "whitespace-nowrap", cell: (p) => <span title={dateTime(p.last_check_at)}>{ago(p.last_check_at)}</span> },
          { key: "x", head: "", cell: (p) => manage && <span className="flex gap-1"><Button busy={busy === `c${p.id}`} onClick={() => void run(`c${p.id}`, () => api("POST", `/ai/providers/${p.id}/check`), "Health check finished")}><HeartPulse className="size-4" aria-hidden />Check</Button><Button size="icon" variant="ghost" aria-label={`Edit ${p.name}`} onClick={() => setForm({ provider: p })}><Pencil className="size-4" /></Button><Button size="icon" variant="ghost" aria-label={`Delete ${p.name}`} onClick={() => { if (confirm(`Delete the provider "${p.name}" and its models? Usage records stay.`)) void run("del", () => api("DELETE", `/ai/providers/${p.id}`), "Provider deleted"); }}><Trash2 className="size-4" /></Button></span> }]} />
      )}
      <Dialog open={!!form} onClose={() => setForm(null)} title={form?.provider ? "Edit provider" : "Add an AI provider"} description="CIT RADAR contacts the endpoint and reads its model list.">{form && data && <ProviderForm provider={form.provider} kinds={data.kinds} onDone={() => setForm(null)} />}</Dialog>
    </Panel>
  );
}
