"use client";

import { t, tx } from "@/lib/i18n";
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
        void run("save", () => (model ? api("PATCH", `/ai/models/${model.id}`, { context_window: window, capabilities: f.capabilities }) : api("POST", "/ai/models", { ...f, provider_id: provider, context_window: window })), t("Model saved")).then((ok) => { if (ok) onDone(); });
      }}>
        {!model && <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("Provider")}>{(id) => <Select id={id} className="w-full" value={provider} onChange={(e) => setF({ ...f, provider_id: Number(e.target.value) })}>{providers?.items.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</Select>}</Field>
          <Field label={t("Model name")} hint={t("Exactly as the provider names it")}>{(id) => <Input id={id} required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
        </div>}
        <Field label={t("Context window in tokens")} hint={t("0 if not known")}>{(id) => <Input id={id} type="number" min={0} value={f.context_window} onChange={(e) => setF({ ...f, context_window: Number(e.target.value) })} />}</Field>
        <fieldset><legend className="mb-1.5 text-[13px] text-soft">{tx("Capabilities")}</legend><div className="flex flex-wrap gap-4">{CAPS.map((c) => <Check key={c} checked={f.capabilities.includes(c)} onChange={(on) => setF({ ...f, capabilities: on ? [...f.capabilities, c] : f.capabilities.filter((x) => x !== c) })}>{human(c)}</Check>)}</div></fieldset>
        <Button type="submit" variant="primary" busy={busy === "save"}>{tx("Save model")}</Button>
      </form>
      {model?.billing === "external" && (
        <form className="space-y-4 border-t border-line pt-4" onSubmit={(e) => { e.preventDefault(); void run("price", () => api("POST", `/ai/models/${model.id}/pricing`, { input_per_million: Number(price.input_per_million), output_per_million: Number(price.output_per_million), currency: price.currency }), t("Price saved. It applies from now on.")).then((ok) => { if (ok) onDone(); }); }}>
          <div><h3 className="text-sm font-medium">{tx("Price per million tokens")}</h3><p className="text-xs text-dim">{tx("Enter the price from your provider.")} {model.pricing ? `${t("Current price in effect since {0}.", day(model.pricing.effective_from))} ` : ""}{tx("Earlier requests keep the price that applied to them.")}</p></div>
          <div className="grid grid-cols-3 gap-3">
            <Field label={t("Input")}>{(id) => <Input id={id} type="number" min={0} step="any" required value={price.input_per_million} onChange={(e) => setPrice({ ...price, input_per_million: e.target.value })} />}</Field>
            <Field label={t("Output")}>{(id) => <Input id={id} type="number" min={0} step="any" required value={price.output_per_million} onChange={(e) => setPrice({ ...price, output_per_million: e.target.value })} />}</Field>
            <Field label={t("Currency")}>{(id) => <Input id={id} required pattern="[A-Z]{3}" value={price.currency} onChange={(e) => setPrice({ ...price, currency: e.target.value.toUpperCase() })} />}</Field>
          </div>
          <Button type="submit" busy={busy === "price"}>{tx("Save price")}</Button>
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
  const choose = (patch: Record<string, number>) => run("choose", () => api("PUT", "/ai/settings", { ...settings, ...patch }), t("Model selected"));
  return (
    <Panel title={t("Models")} action={manage && <Button onClick={() => setForm({ model: null })}><Plus className="size-4" aria-hidden />{tx("Add model")}</Button>}>
      {error ? <ErrorNote error={error} /> : !data ? <Loading rows={4} /> : !data.length ? <Empty title={t("No models")}>{tx("Add a provider first. Its models are discovered during the check.")}</Empty> : (
        <DataTable rows={data} rowKey={(m) => m.id} columns={[
          { key: "n", head: t("Model"), className: "min-w-44", cell: (m) => <><span className="font-medium break-all">{m.name}</span><span className="mt-0.5 flex gap-1">{m.is_default && <Badge color="var(--color-cyan)">{tx("Default")}</Badge>}{m.is_embedding && <Badge color="var(--color-violet)">{tx("Embedding model")}</Badge>}</span></> },
          { key: "p", head: t("Provider"), cell: (m) => <>{m.provider}<div className="text-xs text-dim">{billingLabel(m.billing)}</div></> }, { key: "v", head: t("Version"), cell: (m) => m.version || "—" }, { key: "c", head: t("Context"), right: true, cell: (m) => num(m.context_window) },
          { key: "a", head: t("Available"), cell: (m) => <StatusBadge value={m.available ? "healthy" : "missing"} label={m.available ? t("Available") : t("Not listed")} /> }, { key: "k", head: t("Capabilities"), cell: (m) => <span className="flex flex-wrap gap-1">{m.capabilities.map((c) => <Badge key={c}>{c}</Badge>)}</span> },
          { key: "m", head: t("Price per 1M"), className: "whitespace-nowrap", cell: (m) => (m.billing === "local" ? t("Local, no API charge") : m.pricing ? t("{0} in, {1} out", money(m.pricing.input_per_million, m.pricing.currency), money(m.pricing.output_per_million, m.pricing.currency)) : <span className="text-medium">{tx("Not set")}</span>) },
          { key: "e", head: t("Enabled"), cell: (m) => <Switch checked={m.enabled} disabled={!manage} label={t("{0} enabled", m.name)} onChange={(enabled) => void run("toggle", () => api("PATCH", `/ai/models/${m.id}`, { enabled }))} /> },
          { key: "x", head: "", cell: (m) => manage && <span className="flex flex-wrap gap-1">
            {isChat(m) && !m.is_default && settings && <Button onClick={() => void choose({ default_model_id: m.id })}>{tx("Set default")}</Button>}
            {isEmbedding(m) && !m.is_embedding && settings && <Button onClick={() => void choose({ embedding_model_id: m.id })}>{tx("Use for RAG")}</Button>}
            <Button size="icon" variant="ghost" title={t("Test the model")} aria-label={t("Test {0}", m.name)} busy={busy === `t${m.id}`} onClick={() => void run(`t${m.id}`, async () => { const r = await api<{ ok: boolean; reply?: string; error?: string; latency_ms?: number }>("POST", `/ai/models/${m.id}/test`); toast(r.ok ? t("Reply in {0} ms: {1}", num(r.latency_ms), r.reply) : t("Test failed: {0}", r.error), !r.ok); })}>{busy !== `t${m.id}` && <FlaskConical className="size-4" />}</Button>
            <Button size="icon" variant="ghost" title={t("Edit and set price")} aria-label={t("Edit {0}", m.name)} onClick={() => setForm({ model: m })}><Pencil className="size-4" /></Button>
            <Button size="icon" variant="ghost" aria-label={t("Remove {0}", m.name)} onClick={() => { if (confirm(t("Remove the model \"{0}\"? Usage records stay.", m.name))) void run("del", () => api("DELETE", `/ai/models/${m.id}`), t("Model removed")); }}><Trash2 className="size-4" /></Button></span> }]} />
      )}
      <Dialog open={!!form} onClose={() => setForm(null)} title={form?.model ? form.model.name : t("Add a model")}>{form && <ModelForm model={form.model} onDone={() => setForm(null)} />}</Dialog>
    </Panel>
  );
}
