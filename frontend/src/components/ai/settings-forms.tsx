"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { DatabaseZap } from "lucide-react";
import { useState } from "react";
import { api, get } from "@/lib/api";
import { human, num } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { AiModel, AiSettings } from "@/lib/types";
import { useMe } from "../shell/me";
import { Button, ErrorNote, Field, Input, KV, Loading, Panel, Select, Switch, Textarea } from "../ui";
import { AI_KEYS, isChat, isEmbedding, useAiSettings, useModels } from "./shared";

/** Loads the settings, then mounts the form with them as its starting values. */
function WithSettings({ children }: { children: (s: AiSettings, m: AiModel[]) => React.ReactNode }) {
  const settings = useAiSettings(), models = useModels();
  if (settings.error || models.error) return <ErrorNote error={settings.error ?? models.error} />;
  if (!settings.data || !models.data) return <Loading />;
  return <>{children(settings.data, models.data)}</>;
}
function ModelSelect({ id, models, value, onChange, none }: { id: string; models: AiModel[]; value: number | null; onChange: (v: number | null) => void; none: string }) {
  return <Select id={id} className="w-full" value={value ?? ""} onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}><option value="">{none}</option>{models.map((m) => <option key={m.id} value={m.id}>{m.name} ({m.provider})</option>)}</Select>;
}
function useSettingsForm(initial: AiSettings) {
  const { can } = useMe();
  const { busy, run } = useAction(...AI_KEYS);
  const [f, setF] = useState(initial);
  return { f, set: (v: Partial<AiSettings>) => setF({ ...f, ...v }), busy: busy === "save", locked: !can("ai.settings.manage"), save: (e: React.FormEvent) => { e.preventDefault(); void run("save", () => api("PUT", "/ai/settings", f), t("Settings saved")); } };
}

function General({ initial, models }: { initial: AiSettings; models: AiModel[] }) {
  const { f, set, busy, locked, save } = useSettingsForm(initial);
  const number = (k: "max_output_tokens" | "context_window" | "timeout_seconds" | "temperature", label: string, min: number, max: number, hint?: string, step = 1) => <Field label={label} hint={hint}>{(id) => <Input id={id} type="number" required min={min} max={max} step={step} value={f[k]} onChange={(e) => set({ [k]: Number(e.target.value) })} />}</Field>;
  return (
    <form onSubmit={save}><fieldset disabled={locked} className="space-y-4">
      <div className="flex items-center justify-between gap-3 rounded border border-line p-3"><div className="min-w-0"><p className="text-sm font-medium">{tx("AI features")}</p><p className="text-xs text-dim">{tx("When off, no request is sent to any provider.")}</p></div><Switch label={t("AI features")} checked={f.enabled} disabled={locked} onChange={(enabled) => set({ enabled })} /></div>
      <Field label={t("Default model")} hint={t("The provider follows from the model")}>{(id) => <ModelSelect id={id} models={models.filter(isChat)} value={f.default_model_id} onChange={(v) => set({ default_model_id: v })} none={t("None: evidence without AI analysis")} />}</Field>
      <div className="grid gap-4 sm:grid-cols-2">{number("temperature", t("Temperature"), 0, 2, t("Low values keep answers close to the evidence"), 0.05)}{number("max_output_tokens", t("Maximum output tokens"), 64, 64000)}{number("context_window", t("Context window"), 2048, 2000000, t("Used when the model does not state its own"))}{number("timeout_seconds", t("Response timeout in seconds"), 5, 600)}</div>
      <Field label={t("Additional system instructions")} hint={t("Added to the fixed analyst rules. They cannot switch off citations or evidence checks.")}>{(id) => <Textarea id={id} rows={5} maxLength={4000} value={f.system_instructions} onChange={(e) => set({ system_instructions: e.target.value })} />}</Field>
      <Button type="submit" variant="primary" busy={busy}>{tx("Save")}</Button>
    </fieldset></form>
  );
}
export const GeneralSettings = () => <Panel title={t("General")} className="max-w-3xl"><WithSettings>{(s, m) => <General key={JSON.stringify(s)} initial={s} models={m} />}</WithSettings></Panel>;

const ROUTES = [["assistant", t("AI Assistant")], ["report", t("Report Generator")], ["correlation", t("AI Correlation Engine")], ["news_summary", t("News Summaries")]] as const;
function Routing({ initial, models }: { initial: AiSettings; models: AiModel[] }) {
  const { f, set, busy, locked, save } = useSettingsForm(initial);
  return (
    <form onSubmit={save}><fieldset disabled={locked} className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2">{ROUTES.map(([k, l]) => <Field key={k} label={l}>{(id) => <ModelSelect id={id} models={models.filter(isChat)} value={f.routing[k] ?? null} onChange={(v) => set({ routing: { ...f.routing, [k]: v } })} none={t("Default model")} />}</Field>)}</div>
      <Button type="submit" variant="primary" busy={busy}>{tx("Save routing")}</Button>
    </fieldset></form>
  );
}
export const ModelRouting = () => <Panel title={t("Model routing")}><WithSettings>{(s, m) => <Routing key={JSON.stringify(s)} initial={s} models={m} />}</WithSettings></Panel>;

interface RagStatus { vector_store: string; full_text: string; embedding_model: string | null; embedded: Record<string, number> }
function Rag({ initial, models }: { initial: AiSettings; models: AiModel[] }) {
  const { f, set, busy, locked, save } = useSettingsForm(initial);
  const { data } = useQuery({ queryKey: ["ai-rag"], queryFn: () => get<RagStatus>("/ai/rag"), refetchInterval: 15_000 });
  const { busy: indexing, run } = useAction("ai-rag");
  const total = Object.values(data?.embedded ?? {}).reduce((a, b) => a + b, 0);
  return (
    <div className="space-y-4">
      <KV items={[[t("Vector database"), data?.vector_store], [t("Full-text search"), data?.full_text], [t("Embedding model"), data?.embedding_model ?? t("None: retrieval uses full-text search only")], [t("Embedded records"), total ? Object.entries(data?.embedded ?? {}).map(([k, v]) => `${human(k)} ${num(v)}`).join(", ") : "0"]]} />
      <form onSubmit={save}><fieldset disabled={locked} className="space-y-4">
        <div className="flex items-center justify-between gap-3 rounded border border-line p-3"><div className="min-w-0"><p className="text-sm font-medium">{tx("Context retrieval")}</p><p className="text-xs text-dim">{tx("Adds related records found by search to the evidence.")}</p></div><Switch label={t("Context retrieval")} checked={f.rag_enabled} disabled={locked} onChange={(rag_enabled) => set({ rag_enabled })} /></div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("Embedding model")}>{(id) => <ModelSelect id={id} models={models.filter(isEmbedding)} value={f.embedding_model_id} onChange={(v) => set({ embedding_model_id: v })} none={t("None")} />}</Field>
          <Field label={t("Records to retrieve")}>{(id) => <Input id={id} type="number" min={1} max={20} value={f.rag_top_k} onChange={(e) => set({ rag_top_k: Number(e.target.value) })} />}</Field>
        </div>
        <div className="flex flex-wrap gap-2"><Button type="submit" variant="primary" busy={busy}>{tx("Save retrieval settings")}</Button><Button busy={indexing === "index"} disabled={!data?.embedding_model} onClick={() => void run("index", () => api("POST", "/ai/rag/reindex"), t("Indexing queued"))}><DatabaseZap className="size-4" aria-hidden />{tx("Index records")}</Button></div>
      </fieldset></form>
    </div>
  );
}
export const RagSettings = () => <Panel title={t("Retrieval (RAG)")}><WithSettings>{(s, m) => <Rag key={JSON.stringify(s)} initial={s} models={m} />}</WithSettings></Panel>;
