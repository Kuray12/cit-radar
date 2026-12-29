"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { api, get } from "@/lib/api";
import { human, num } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Limit } from "@/lib/types";
import { useMe } from "../shell/me";
import { Button, Check, DataTable, Dialog, Empty, ErrorNote, Field, Input, Loading, Panel, Select, Switch } from "../ui";

type Form = Omit<Limit, "id" | "used" | "used_pct"> & { id?: number };
const NEW: Form = { scope: "global", scope_value: "", period: "day", max_tokens: 100000, action: "warn", thresholds: [50, 75, 90, 100], enabled: true };
const SCOPE: Record<string, string> = { global: t("Whole platform"), user: t("User"), model: t("Model") };
const PERIOD: Record<string, string> = { day: t("per day"), month: t("per month"), request: t("per request") };
const ACTION: Record<string, string> = { warn: t("Warn administrators"), throttle: t("Slow down requests"), block: t("Block requests") };

export function Limits() {
  const { can } = useMe();
  const manage = can("ai.settings.manage");
  const { busy, run } = useAction("ai-limits");
  const { data, error } = useQuery({ queryKey: ["ai-limits"], queryFn: () => get<Limit[]>("/ai/limits"), refetchInterval: 30_000 });
  const { data: known } = useQuery({ queryKey: ["ai-usage", "filters"], queryFn: () => get<{ models: string[]; users: string[] }>("/ai/usage/filters") });
  const [f, setF] = useState<Form | null>(null);
  const set = (v: Partial<Form>) => setF((x) => x && { ...x, ...v });
  const body = ({ scope, scope_value, period, max_tokens, action, thresholds, enabled }: Form) => ({ scope, scope_value, period, max_tokens, action, thresholds, enabled });
  return (
    <Panel title={t("Usage limits and alerts")} action={manage && <Button onClick={() => setF(NEW)}><Plus className="size-4" aria-hidden />{tx("Add limit")}</Button>}>
      {error ? <ErrorNote error={error} /> : !data ? <Loading rows={2} /> : !data.length ? <Empty title={t("No limits set")}>{tx("Add a daily or monthly limit to be warned before consumption gets too high.")}</Empty> : (
        <DataTable rows={data} rowKey={(l) => l.id} columns={[
          { key: "s", head: t("Applies to"), cell: (l) => <>{SCOPE[l.scope]}{l.scope !== "global" && <div className="text-xs text-dim">{l.scope_value || t("Each {0} separately", l.scope)}</div>}</> }, { key: "m", head: t("Limit"), cell: (l) => t("{0} tokens {1}", num(l.max_tokens), PERIOD[l.period]) },
          { key: "u", head: t("Used"), className: "min-w-40", cell: (l) => (l.used_pct === null ? <span className="text-dim">{l.period === "request" ? t("Checked for each request") : t("Counted separately")}</span> : <><span className="tabular-nums">{num(l.used)} ({l.used_pct}%)</span><div className="mt-1 h-1.5 overflow-hidden rounded-full bg-panel-2" aria-hidden><div className="h-full rounded-full" style={{ width: `${Math.min(l.used_pct, 100)}%`, background: `var(--color-${l.used_pct >= 100 ? "critical" : l.used_pct >= 90 ? "high" : l.used_pct >= 75 ? "medium" : "healthy"})` }} /></div></>) },
          { key: "a", head: t("At the limit"), cell: (l) => ACTION[l.action] }, { key: "t", head: t("Alerts at"), cell: (l) => l.thresholds.map((t) => `${t}%`).join(", ") || t("None") },
          { key: "e", head: t("Active"), cell: (l) => <Switch checked={l.enabled} disabled={!manage} label={t("Limit active")} onChange={(enabled) => void run("t", () => api("PUT", `/ai/limits/${l.id}`, body({ ...l, enabled })))} /> },
          { key: "x", head: "", cell: (l) => manage && <span className="flex"><Button size="icon" variant="ghost" aria-label={t("Edit limit")} onClick={() => setF(l)}><Pencil className="size-4" /></Button><Button size="icon" variant="ghost" aria-label={t("Delete limit")} onClick={() => { if (confirm(t("Delete this usage limit?"))) void run("d", () => api("DELETE", `/ai/limits/${l.id}`), t("Limit deleted")); }}><Trash2 className="size-4" /></Button></span> }]} />
      )}
      <Dialog open={!!f} onClose={() => setF(null)} title={f?.id ? t("Edit usage limit") : t("Add a usage limit")}>
        {f && <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void run("save", () => api(f.id ? "PUT" : "POST", `/ai/limits${f.id ? `/${f.id}` : ""}`, body(f)), t("Limit saved")).then((ok) => { if (ok) setF(null); }); }}>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("Applies to")}>{(id) => <Select id={id} className="w-full" value={f.scope} onChange={(e) => set({ scope: e.target.value, scope_value: "" })}>{Object.entries(SCOPE).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>}</Field>
            {f.scope !== "global" && <Field label={SCOPE[f.scope] ?? ""} hint={t("Empty: each {0} has this limit", f.scope)}>{(id) => <><Input id={id} list={`${id}-l`} value={f.scope_value} onChange={(e) => set({ scope_value: e.target.value })} /><datalist id={`${id}-l`}>{(f.scope === "user" ? known?.users : known?.models)?.map((x) => <option key={x} value={x} />)}</datalist></>}</Field>}
            <Field label={t("Period")}>{(id) => <Select id={id} className="w-full" value={f.period} onChange={(e) => set({ period: e.target.value })}><option value="day">{tx("Day")}</option><option value="month">{tx("Month")}</option><option value="request">{tx("Single request")}</option></Select>}</Field>
            <Field label={t("Maximum tokens")}>{(id) => <Input id={id} type="number" min={100} required value={f.max_tokens} onChange={(e) => set({ max_tokens: Number(e.target.value) })} />}</Field>
            <Field label={t("At the limit")}>{(id) => <Select id={id} className="w-full" value={f.action} onChange={(e) => set({ action: e.target.value })}>{Object.entries(ACTION).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>}</Field>
          </div>
          <fieldset><legend className="mb-1.5 text-[13px] text-soft">{tx("Alert administrators at")}</legend><div className="flex gap-4">{[50, 75, 90, 100].map((t) => <Check key={t} checked={f.thresholds.includes(t)} onChange={(on) => set({ thresholds: on ? [...f.thresholds, t].sort((a, b) => a - b) : f.thresholds.filter((x) => x !== t) })}>{human(`${t}%`)}</Check>)}</div></fieldset>
          <Button type="submit" variant="primary" busy={busy === "save"}>{tx("Save limit")}</Button>
        </form>}
      </Dialog>
    </Panel>
  );
}
