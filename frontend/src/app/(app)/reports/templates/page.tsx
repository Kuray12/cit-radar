"use client";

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
      <PageHeader title="Report Templates" description="Saved report configurations. Built-in templates cover the thirteen report categories." actions={can("reports.manage") && <Button variant="primary" onClick={() => setOpen(true)}><Plus className="size-4" aria-hidden />New template</Button>} />
      {error ? <ErrorNote error={error} /> : !data ? <Loading /> : (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {data.map((t) => (
            <section key={t.id} className="panel flex flex-col p-4">
              <h2 className="flex items-start justify-between gap-2 text-[15px] font-medium">{t.name}{!t.is_system && <Badge color="var(--color-cyan)">Custom</Badge>}</h2>
              {!t.is_system && t.description && <p className="mt-1 text-[13px] text-soft">{t.description}</p>}
              <div className="my-3 flex flex-1 flex-wrap content-start gap-1">{t.sections.map((s) => <Badge key={s}>{sectionLabel(s)}</Badge>)}</div>
              <div className="flex items-center justify-between"><span className="text-xs text-dim">Last {t.defaults.window_days ?? 7} days</span><span className="flex gap-1">{!t.is_system && can("reports.manage") && <Button size="icon" variant="ghost" aria-label={`Delete ${t.name}`} onClick={() => { if (confirm(`Delete the template "${t.name}"?`)) void run("del", () => api("DELETE", `/report-templates/${t.id}`), "Template deleted"); }}><Trash2 className="size-4" /></Button>}{can("reports.generate") && <Link href={`/reports/generate?template=${t.id}`} className={buttonClass()}><FilePlus2 className="size-4" aria-hidden />Use</Link>}</span></div>
            </section>
          ))}
        </div>
      )}
      <Dialog open={open} onClose={() => setOpen(false)} title="New report template" wide>
        {meta && <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void run("save", () => api("POST", "/report-templates", { ...form, category: "custom", defaults: config }), "Template saved").then((ok) => { if (ok) setOpen(false); }); }}>
          <div className="grid gap-4 sm:grid-cols-[1fr_160px]">
            <Field label="Name">{(id) => <Input id={id} required minLength={3} maxLength={100} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
            <Field label="Period in days">{(id) => <Input id={id} type="number" min={1} max={366} required value={form.window_days} onChange={(e) => setForm({ ...form, window_days: Number(e.target.value) })} />}</Field>
          </div>
          <Field label="Description">{(id) => <Input id={id} maxLength={400} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />}</Field>
          <ConfigFields value={config} onChange={setConfig} meta={meta} />
          <Button type="submit" variant="primary" busy={busy === "save"} disabled={!config.formats.length}>Save template</Button>
        </form>}
      </Dialog>
    </>
  );
}
export default function Page() { return <Gate perm="reports.read"><View /></Gate>; }
