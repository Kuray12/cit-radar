"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { FilePlus2, Plus, Trash2 } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { ConfigFields, REPORT_DEFAULTS, sectionLabel, useReportMeta } from "@/components/reports/report-form";
import type { Template } from "@/components/reports/types";
import { Gate, useMe } from "@/components/shell/me";
import { Badge, Button, buttonClass, Dialog, ErrorNote, Field, Input, Loading, PageHeader } from "@/components/ui";
import { api, get } from "@/lib/api";
import { useAction } from "@/lib/hooks";

function View() {
  const { can } = useMe();
  const { busy, run } = useAction("templates");
  const { data, error } = useQuery({ queryKey: ["templates"], queryFn: () => get<Template[]>("/report-templates") });
  const { data: meta } = useReportMeta();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ name: "", description: "", window_days: 7 });
  const [config, setConfig] = useState(REPORT_DEFAULTS);
  return (
    <>
      <PageHeader title={t("Report Templates")} description={t("Saved report configurations. Built-in templates cover the thirteen report categories.")} actions={can("reports.manage") && <Button variant="primary" onClick={() => setOpen(true)}><Plus className="size-4" aria-hidden />{tx("New template")}</Button>} />
      {error ? <ErrorNote error={error} /> : !data ? <Loading /> : (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {data.map((tpl) => (
            <section key={tpl.id} className="panel flex flex-col p-4">
              <h2 className="flex items-start justify-between gap-2 text-[15px] font-medium">{tpl.is_system ? ts(tpl.name) : tpl.name}{!tpl.is_system && <Badge color="var(--color-cyan)">{tx("Custom")}</Badge>}</h2>
              {!tpl.is_system && tpl.description && <p className="mt-1 text-[13px] text-soft">{tpl.description}</p>}
              <div className="my-3 flex flex-1 flex-wrap content-start gap-1">{tpl.sections.map((s) => <Badge key={s}>{sectionLabel(s)}</Badge>)}</div>
              <div className="flex items-center justify-between"><span className="text-xs text-dim">{tx("Last {0} days", tpl.defaults.window_days ?? 7)}</span><span className="flex gap-1">{!tpl.is_system && can("reports.manage") && <Button size="icon" variant="ghost" aria-label={t("Delete {0}", tpl.name)} onClick={() => { if (confirm(t("Delete the template \"{0}\"?", tpl.name))) void run("del", () => api("DELETE", `/report-templates/${tpl.id}`), t("Template deleted")); }}><Trash2 className="size-4" /></Button>}{can("reports.generate") && <Link href={`/reports/generate?template=${tpl.id}`} className={buttonClass()}><FilePlus2 className="size-4" aria-hidden />{tx("Use")}</Link>}</span></div>
            </section>
          ))}
        </div>
      )}
      <Dialog open={open} onClose={() => setOpen(false)} title={t("New report template")} wide>
        {meta && <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void run("save", () => api("POST", "/report-templates", { ...form, category: "custom", defaults: config }), t("Template saved")).then((ok) => { if (ok) setOpen(false); }); }}>
          <div className="grid gap-4 sm:grid-cols-[1fr_160px]">
            <Field label={t("Name")}>{(id) => <Input id={id} required minLength={3} maxLength={100} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
            <Field label={t("Period in days")}>{(id) => <Input id={id} type="number" min={1} max={366} required value={form.window_days} onChange={(e) => setForm({ ...form, window_days: Number(e.target.value) })} />}</Field>
          </div>
          <Field label={t("Description")}>{(id) => <Input id={id} maxLength={400} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />}</Field>
          <ConfigFields value={config} onChange={setConfig} meta={meta} />
          <Button type="submit" variant="primary" busy={busy === "save"} disabled={!config.formats.length}>{tx("Save template")}</Button>
        </form>}
      </Dialog>
    </>
  );
}
export default function Page() { return <Gate perm="reports.read"><View /></Gate>; }
