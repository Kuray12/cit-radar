"use client";

import { FlaskConical, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { day, human, money, num } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { AiModel } from "@/lib/types";
import { useToast } from "../providers";
import { useMe } from "../shell/me";
import { Badge, Button, Check, DataTable, Dialog, Empty, ErrorNote, Field, Input, Loading, Panel, Select, StatusBadge, Switch } from "../ui";
import { AI_KEYS, billingLabel, isChat, isEmbedding, useAiSettings, useModels, useProviders } from "./shared";

const CAPS = ["chat", "tools", "embedding", "vision", "thinking"];

function ModelForm({ model, onDone }: { model: AiModel | null; onDone: () => void }) {
  const { data: providers } = useProviders();
  const { busy, run } = useAction(...AI_KEYS);
  const [f, setF] = useState({ provider_id: model?.provider_id ?? 0, name: model?.name ?? "", version: model?.version ?? "", context_window: model?.context_window ?? 0, capabilities: model?.capabilities ?? ["chat"] });
  const [price, setPrice] = useState({ input_per_million: String(model?.pricing?.input_per_million ?? ""), output_per_million: String(model?.pricing?.output_per_million ?? ""), currency: model?.pricing?.currency ?? "USD" });
  const provider = f.provider_id || providers?.items[0]?.id || 0;
  return (
    <div className="space-y-5">
      <form className="space-y-4" onSubmit={(e) => {
        e.preventDefault();
        const window = f.context_window || null;
        void run("save", () => (model ? api("PATCH", `/ai/models/${model.id}`, { context_window: window, capabilities: f.capabilities }) : api("POST", "/ai/models", { ...f, provider_id: provider, context_window: window })), "Model saved").then((ok) => { if (ok) onDone(); });
      }}>
        {!model && <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Provider">{(id) => <Select id={id} className="w-full" value={provider} onChange={(e) => setF({ ...f, provider_id: Number(e.target.value) })}>{providers?.items.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</Select>}</Field>
          <Field label="Model name" hint="Exactly as the provider names it">{(id) => <Input id={id} required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
        </div>}
        <Field label="Context window in tokens" hint="0 if not known">{(id) => <Input id={id} type="number" min={0} value={f.context_window} onChange={(e) => setF({ ...f, context_window: Number(e.target.value) })} />}</Field>
        <fieldset><legend className="mb-1.5 text-[13px] text-soft">Capabilities</legend><div className="flex flex-wrap gap-4">{CAPS.map((c) => <Check key={c} checked={f.capabilities.includes(c)} onChange={(on) => setF({ ...f, capabilities: on ? [...f.capabilities, c] : f.capabilities.filter((x) => x !== c) })}>{human(c)}</Check>)}</div></fieldset>
        <Button type="submit" variant="primary" busy={busy === "save"}>Save model</Button>
      </form>
      {model?.billing === "external" && (
        <form className="space-y-4 border-t border-line pt-4" onSubmit={(e) => { e.preventDefault(); void run("price", () => api("POST", `/ai/models/${model.id}/pricing`, { input_per_million: Number(price.input_per_million), output_per_million: Number(price.output_per_million), currency: price.currency }), "Price saved. It applies from now on.").then((ok) => { if (ok) onDone(); }); }}>
          <div><h3 className="text-sm font-medium">Price per million tokens</h3><p className="text-xs text-dim">Enter the price from your provider. {model.pricing ? `Current price in effect since ${day(model.pricing.effective_from)}. ` : ""}Earlier requests keep the price that applied to them.</p></div>
          <div className="grid grid-cols-3 gap-3">
            <Field label="Input">{(id) => <Input id={id} type="number" min={0} step="any" required value={price.input_per_million} onChange={(e) => setPrice({ ...price, input_per_million: e.target.value })} />}</Field>
            <Field label="Output">{(id) => <Input id={id} type="number" min={0} step="any" required value={price.output_per_million} onChange={(e) => setPrice({ ...price, output_per_million: e.target.value })} />}</Field>
            <Field label="Currency">{(id) => <Input id={id} required pattern="[A-Z]{3}" value={price.currency} onChange={(e) => setPrice({ ...price, currency: e.target.value.toUpperCase() })} />}</Field>
          </div>
          <Button type="submit" busy={busy === "price"}>Save price</Button>
        </form>
      )}
    </div>
  );
}

export function Models() {
  const { can } = useMe();
  const manage = can("ai.settings.manage");
  const toast = useToast();
  const { data, error } = useModels();
  const { data: settings } = useAiSettings();
  const { busy, run } = useAction(...AI_KEYS, "ai-usage");
  const [form, setForm] = useState<{ model: AiModel | null } | null>(null);
  const choose = (patch: Record<string, number>) => run("choose", () => api("PUT", "/ai/settings", { ...settings, ...patch }), "Model selected");
  return (
    <Panel title="Models" action={manage && <Button onClick={() => setForm({ model: null })}><Plus className="size-4" aria-hidden />Add model</Button>}>
      {error ? <ErrorNote error={error} /> : !data ? <Loading rows={4} /> : !data.length ? <Empty title="No models">Add a provider first. Its models are discovered during the check.</Empty> : (
        <DataTable rows={data} rowKey={(m) => m.id} columns={[
          { key: "n", head: "Model", className: "min-w-44", cell: (m) => <><span className="font-medium break-all">{m.name}</span><span className="mt-0.5 flex gap-1">{m.is_default && <Badge color="var(--color-cyan)">Default</Badge>}{m.is_embedding && <Badge color="var(--color-violet)">Embedding model</Badge>}</span></> },
          { key: "p", head: "Provider", cell: (m) => <>{m.provider}<div className="text-xs text-dim">{billingLabel(m.billing)}</div></> }, { key: "v", head: "Version", cell: (m) => m.version || "—" }, { key: "c", head: "Context", right: true, cell: (m) => num(m.context_window) },
          { key: "a", head: "Available", cell: (m) => <StatusBadge value={m.available ? "healthy" : "missing"} label={m.available ? "Available" : "Not listed"} /> }, { key: "k", head: "Capabilities", cell: (m) => <span className="flex flex-wrap gap-1">{m.capabilities.map((c) => <Badge key={c}>{c}</Badge>)}</span> },
          { key: "m", head: "Price per 1M", className: "whitespace-nowrap", cell: (m) => (m.billing === "local" ? "Local, no API charge" : m.pricing ? `${money(m.pricing.input_per_million, m.pricing.currency)} in, ${money(m.pricing.output_per_million, m.pricing.currency)} out` : <span className="text-medium">Not set</span>) },
          { key: "e", head: "Enabled", cell: (m) => <Switch checked={m.enabled} disabled={!manage} label={`${m.name} enabled`} onChange={(enabled) => void run("toggle", () => api("PATCH", `/ai/models/${m.id}`, { enabled }))} /> },
          { key: "x", head: "", cell: (m) => manage && <span className="flex flex-wrap gap-1">
            {isChat(m) && !m.is_default && settings && <Button onClick={() => void choose({ default_model_id: m.id })}>Set default</Button>}
            {isEmbedding(m) && !m.is_embedding && settings && <Button onClick={() => void choose({ embedding_model_id: m.id })}>Use for RAG</Button>}
            <Button size="icon" variant="ghost" title="Test the model" aria-label={`Test ${m.name}`} busy={busy === `t${m.id}`} onClick={() => void run(`t${m.id}`, async () => { const r = await api<{ ok: boolean; reply?: string; error?: string; latency_ms?: number }>("POST", `/ai/models/${m.id}/test`); toast(r.ok ? `Reply in ${num(r.latency_ms)} ms: ${r.reply}` : `Test failed: ${r.error}`, !r.ok); })}>{busy !== `t${m.id}` && <FlaskConical className="size-4" />}</Button>
            <Button size="icon" variant="ghost" title="Edit and set price" aria-label={`Edit ${m.name}`} onClick={() => setForm({ model: m })}><Pencil className="size-4" /></Button>
            <Button size="icon" variant="ghost" aria-label={`Remove ${m.name}`} onClick={() => { if (confirm(`Remove the model "${m.name}"? Usage records stay.`)) void run("del", () => api("DELETE", `/ai/models/${m.id}`), "Model removed"); }}><Trash2 className="size-4" /></Button></span> }]} />
      )}
      <Dialog open={!!form} onClose={() => setForm(null)} title={form?.model ? form.model.name : "Add a model"}>{form && <ModelForm model={form.model} onDone={() => setForm(null)} />}</Dialog>
    </Panel>
  );
}
