"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { ConfigFields, REPORT_DEFAULTS, useReportMeta, type ReportConfig } from "@/components/reports/report-form";
import type { Schedule } from "@/components/reports/types";
import { Gate, useMe } from "@/components/shell/me";
import { Button, DataTable, Dialog, Empty, ErrorNote, Field, Input, Loading, PageHeader, Select, StatusBadge, Switch } from "@/components/ui";
import { api, get } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useAction } from "@/lib/hooks";

interface Form { id?: number; name: string; category: string; freq: string; time: string; cron: string; timezone: string; window_days: number; enabled: boolean; config: ReportConfig }
const NEW: Form = { name: "", category: "weekly", freq: "weekly", time: "07:00", cron: "", timezone: "Asia/Jakarta", window_days: 7, enabled: true, config: REPORT_DEFAULTS };
const PATTERN: Record<string, string> = { daily: "* * *", weekly: "* * 1", monthly: "1 * *" };
const cronOf = (f: Form) => { const [h, m] = f.time.split(":").map(Number); return f.freq === "custom" ? f.cron.trim() : `${m} ${h} ${PATTERN[f.freq]}`; };
function describe(cron: string): string {
  const [m, h, ...rest] = cron.split(" ");
  const name = Object.entries(PATTERN).find(([, p]) => p === rest.join(" "))?.[0];
  return name && /^\d+$/.test(m ?? "") && /^\d+$/.test(h ?? "") ? t("{0} at {1}", { daily: t("Every day"), weekly: t("Every Monday"), monthly: t("First day of the month") }[name], `${h?.padStart(2, "0")}:${m?.padStart(2, "0")}`) : cron;
}
const body = (f: Form) => ({ name: f.name, category: f.category, cron: cronOf(f), timezone: f.timezone, window_days: f.window_days, enabled: f.enabled, config: f.config });
const toForm = (s: Schedule): Form => ({ ...NEW, ...s, freq: "custom", config: { ...REPORT_DEFAULTS, ...s.config } });

function View() {
  const { can } = useMe();
  const manage = can("reports.manage");
  const { busy, run } = useAction("schedules");
  const { data, error } = useQuery({ queryKey: ["schedules"], queryFn: () => get<Schedule[]>("/scheduled-reports") });
  const { data: meta } = useReportMeta();
  const [form, setForm] = useState<Form | null>(null);
  const set = (v: Partial<Form>) => setForm((f) => f && { ...f, ...v });
  return (
    <>
      <PageHeader title={t("Scheduled Reports")} description={t("Reports that are generated automatically. Administrators are notified when one fails.")} actions={manage && <Button variant="primary" onClick={() => setForm(NEW)}><Plus className="size-4" aria-hidden />{tx("New schedule")}</Button>} />
      <section className="panel p-3">
        {error ? <ErrorNote error={error} /> : !data ? <Loading /> : !data.length ? <Empty title={t("No schedules")}>{tx("Create one to receive a daily, weekly or monthly report.")}</Empty> : (
          <DataTable rows={data} rowKey={(s) => s.id} columns={[
            { key: "n", head: t("Name"), cell: (s) => <><span className="font-medium">{s.name}</span><div className="text-xs text-dim">{s.category_label}</div></> }, { key: "c", head: t("Schedule"), cell: (s) => <>{describe(s.cron)}<div className="text-xs text-dim">{tx("{0}, last {1} days", s.timezone, s.window_days)}</div></> },
            { key: "x", head: t("Next run"), cell: (s) => (s.enabled ? dateTime(s.next_run_at) : t("Paused")) }, { key: "l", head: t("Last run"), cell: (s) => <>{s.last_run_at ? dateTime(s.last_run_at) : t("Not yet")} {s.last_status && <StatusBadge value={s.last_status} />}</> },
            { key: "e", head: t("Active"), cell: (s) => <Switch checked={s.enabled} disabled={!manage} label={t("{0} active", s.name)} onChange={(enabled) => void run("toggle", () => api("PUT", `/scheduled-reports/${s.id}`, { ...body(toForm(s)), cron: s.cron, enabled }))} /> },
            { key: "a", head: "", cell: (s) => manage && <span className="flex"><Button size="icon" variant="ghost" aria-label={t("Edit {0}", s.name)} onClick={() => setForm(toForm(s))}><Pencil className="size-4" /></Button><Button size="icon" variant="ghost" aria-label={t("Delete {0}", s.name)} onClick={() => { if (confirm(t("Delete the schedule \"{0}\"?", s.name))) void run("del", () => api("DELETE", `/scheduled-reports/${s.id}`), t("Schedule deleted")); }}><Trash2 className="size-4" /></Button></span> }]} />
        )}
      </section>
      <Dialog open={!!form} onClose={() => setForm(null)} title={form?.id ? t("Edit schedule") : t("New schedule")} wide>
        {form && meta && <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void run("save", () => api(form.id ? "PUT" : "POST", `/scheduled-reports${form.id ? `/${form.id}` : ""}`, body(form)), t("Schedule saved")).then((ok) => { if (ok) setForm(null); }); }}>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("Name")}>{(id) => <Input id={id} required minLength={3} maxLength={120} value={form.name} onChange={(e) => set({ name: e.target.value })} />}</Field>
            <Field label={t("Report category")}>{(id) => <Select id={id} className="w-full" value={form.category} onChange={(e) => set({ category: e.target.value })}>{meta.categories.map((c) => <option key={c.key} value={c.key}>{ts(c.label)}</option>)}</Select>}</Field>
            <Field label={t("Repeat")}>{(id) => <Select id={id} className="w-full" value={form.freq} onChange={(e) => set({ freq: e.target.value, cron: form.cron || cronOf(form) })}><option value="daily">{tx("Every day")}</option><option value="weekly">{tx("Every Monday")}</option><option value="monthly">{tx("First day of the month")}</option><option value="custom">{tx("Cron expression")}</option></Select>}</Field>
            {form.freq === "custom" ? <Field label={t("Cron expression")} hint={t("Minute, hour, day, month, weekday")}>{(id) => <Input id={id} required value={form.cron} onChange={(e) => set({ cron: e.target.value })} />}</Field> : <Field label={t("Time")}>{(id) => <Input id={id} type="time" required value={form.time} onChange={(e) => set({ time: e.target.value })} />}</Field>}
            <Field label={t("Time zone")}>{(id) => <Input id={id} required value={form.timezone} onChange={(e) => set({ timezone: e.target.value })} />}</Field>
            <Field label={t("Period in days")}>{(id) => <Input id={id} type="number" min={1} max={366} required value={form.window_days} onChange={(e) => set({ window_days: Number(e.target.value) })} />}</Field>
          </div>
          <ConfigFields value={form.config} onChange={(config) => set({ config })} meta={meta} />
          <Button type="submit" variant="primary" busy={busy === "save"} disabled={!form.config.formats.length}>{tx("Save schedule")}</Button>
        </form>}
      </Dialog>
    </>
  );
}
export default function Page() { return <Gate perm="reports.read"><View /></Gate>; }
