"use client";

import { t, ts, tx } from "@/lib/i18n";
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
      void run("save", () => (provider ? api("PATCH", `/ai/providers/${provider.id}`, { ...body, kind: undefined }) : api("POST", "/ai/providers", body)), provider ? t("Provider saved") : t("Provider added and checked")).then((ok) => { if (ok) onDone(); });
    }}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("Type")}>{(id) => <Select id={id} className="w-full" disabled={!!provider} value={f.kind} onChange={(e) => { const k = kinds.find((x) => x.key === e.target.value); setF({ ...f, kind: e.target.value, endpoint: k?.endpoint ?? "", billing: k?.billing ?? "external" }); }}>{kinds.map((k) => <option key={k.key} value={k.key}>{k.label}</option>)}</Select>}</Field>
        <Field label={t("Name")}>{(id) => <Input id={id} required minLength={2} maxLength={80} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
      </div>
      <Field label={t("Endpoint")} hint={kind?.key === "ollama" ? t("For Ollama on the Docker host: http://host.docker.internal:11434") : t("Base address, usually ending in /v1")}>{(id) => <Input id={id} type="url" required value={f.endpoint} onChange={(e) => setF({ ...f, endpoint: e.target.value })} />}</Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={f.kind === "openai" ? t("API key") : t("API key (optional)")} hint={provider?.api_key_hint ? t("Stored key: {0}", provider.api_key_hint) : t("Encrypted on the server and never shown again")}>{(id) => <Input id={id} type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} />}</Field>
        <Field label={t("Billing")} hint={t("Local usage counts tokens but no API charge")}>{(id) => <Select id={id} className="w-full" value={f.billing} onChange={(e) => setF({ ...f, billing: e.target.value })}><option value="local">{tx("Local")}</option><option value="external">{tx("External API")}</option></Select>}</Field>
      </div>
      <Check checked={f.enabled} onChange={(enabled) => setF({ ...f, enabled })}>{tx("Enabled")}</Check>
      <Button type="submit" variant="primary" busy={busy === "save"}>{provider ? t("Save") : t("Add and check")}</Button>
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
    <Panel title={t("AI providers")} action={manage && <Button variant="primary" onClick={() => setForm({ provider: null })}><Plus className="size-4" aria-hidden />{tx("Add provider")}</Button>}>
      {error ? <ErrorNote error={error} /> : !data ? <Loading rows={3} /> : !data.items.length ? <Empty title={t("No AI provider configured")}>{tx("Without one, the assistant and reports still show collected evidence, but no AI analysis.")}</Empty> : (
        <DataTable rows={data.items} rowKey={(p) => p.id} columns={[
          { key: "n", head: t("Provider"), cell: (p) => <><span className="font-medium">{p.name}</span><div className="text-xs text-dim">{p.kind_label}</div></> }, { key: "e", head: t("Endpoint"), className: "break-all min-w-40", cell: (p) => p.endpoint },
          { key: "s", head: t("Connection"), className: "max-w-64", cell: (p) => <><StatusBadge value={p.status} />{p.last_error && <div className="mt-1 text-xs break-words text-soft">{ts(p.last_error)}</div>}</> },
          { key: "a", head: t("Authentication"), cell: (p) => ({ configured: t("Key {0}", p.api_key_hint), missing: t("Key required") })[p.auth_status] ?? t("No key set") }, { key: "b", head: t("Billing"), cell: (p) => billingLabel(p.billing) },
          { key: "c", head: t("Last health check"), className: "whitespace-nowrap", cell: (p) => <span title={dateTime(p.last_check_at)}>{ago(p.last_check_at)}</span> },
          { key: "x", head: "", cell: (p) => manage && <span className="flex gap-1"><Button busy={busy === `c${p.id}`} onClick={() => void run(`c${p.id}`, () => api("POST", `/ai/providers/${p.id}/check`), t("Health check finished"))}><HeartPulse className="size-4" aria-hidden />{tx("Check")}</Button><Button size="icon" variant="ghost" aria-label={t("Edit {0}", p.name)} onClick={() => setForm({ provider: p })}><Pencil className="size-4" /></Button><Button size="icon" variant="ghost" aria-label={t("Delete {0}", p.name)} onClick={() => { if (confirm(t("Delete the provider \"{0}\" and its models? Usage records stay.", p.name))) void run("del", () => api("DELETE", `/ai/providers/${p.id}`), t("Provider deleted")); }}><Trash2 className="size-4" /></Button></span> }]} />
      )}
      <Dialog open={!!form} onClose={() => setForm(null)} title={form?.provider ? t("Edit provider") : t("Add an AI provider")} description={t("CIT RADAR contacts the endpoint and reads its model list.")}>{form && data && <ProviderForm provider={form.provider} kinds={data.kinds} onDone={() => setForm(null)} />}</Dialog>
    </Panel>
  );
}
