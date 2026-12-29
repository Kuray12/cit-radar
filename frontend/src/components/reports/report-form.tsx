"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { FilePlus2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { useReportLanguage } from "@/lib/stored";
import { api, get } from "@/lib/api";
import { human } from "@/lib/format";
import type { Report, ReportMeta } from "@/lib/types";
import { useToast } from "../providers";
import { Button, Check, ErrorNote, Field, Input, Loading, Select } from "../ui";

export interface ReportConfig {
  severity: string[]; countries: string[]; sector: string; sources: string[]; sections: string[]; focus: string[]; detail: string; language: string; formats: string[]; classification: string;
}
export const REPORT_DEFAULTS: ReportConfig = { severity: [], countries: [], sector: "", sources: [], sections: [], focus: [], detail: "standard", language: "en", formats: ["pdf"], classification: "TLP:AMBER — CONFIDENTIAL" };
export const useReportMeta = () => useQuery({ queryKey: ["report-meta"], queryFn: () => get<ReportMeta>("/reports/meta"), staleTime: 300_000 });

const SECTION: Record<string, string> = { vulnerabilities: t("Vulnerabilities"), kev: "CISA KEV", ransomware: t("Ransomware"), phishing: t("Phishing"), incidents: t("Cyber attacks"), actors: t("Threat actors"), malware: t("Malware and tools"), news: t("News"), subject: t("Subject"), campaigns: t("Campaigns"), iocs: t("IOCs") };
export const sectionLabel = (k: string) => SECTION[k] ?? human(k);
const flip = (list: string[], v: string) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);
const words = (v: string) => v.split(",").map((x) => x.trim()).filter(Boolean);

function Checks({ label, options, value, onChange, name = human }: { label: string; options: string[]; value: string[]; onChange: (v: string[]) => void; name?: (k: string) => string }) {
  return <fieldset><legend className="mb-1.5 text-[13px] text-soft">{label}</legend><div className="flex flex-wrap gap-x-4 gap-y-1.5">{options.map((o) => <Check key={o} checked={value.includes(o)} onChange={() => onChange(flip(value, o))}>{name(o)}</Check>)}</div></fieldset>;
}

/** Filters and output options. Used for single reports, templates and schedules. */
export function ConfigFields({ value, onChange, meta, compact }: { value: ReportConfig; onChange: (v: ReportConfig) => void; meta: ReportMeta; compact?: boolean }) {
  const set = <K extends keyof ReportConfig>(k: K, v: ReportConfig[K]) => onChange({ ...value, [k]: v });
  return (
    <>
      <Checks label={t("Threat categories (none selected: use the category's sections)")} options={meta.sections} value={value.sections} onChange={(v) => set("sections", v)} name={sectionLabel} />
      <Checks label={t("Severity (none selected: all)")} options={["critical", "high", "medium", "low"]} value={value.severity} onChange={(v) => set("severity", v)} />
      <div className={compact ? "space-y-3" : "grid gap-4 sm:grid-cols-2"}>
        <Field label={t("Countries")} hint={t("Two-letter codes separated by commas, such as ID, SG. Empty: worldwide")}>{(id) => <Input id={id} defaultValue={value.countries.join(", ")} onBlur={(e) => set("countries", words(e.target.value))} />}</Field>
        <Field label={t("Industry sector")} hint={t("For example Healthcare. Empty: all sectors")}>{(id) => <Input id={id} value={value.sector} onChange={(e) => set("sector", e.target.value)} />}</Field>
        <Field label={t("Focus")} hint={t("CVE, actor, malware or IOC, separated by commas")}>{(id) => <Input id={id} defaultValue={value.focus.join(", ")} onBlur={(e) => set("focus", words(e.target.value))} />}</Field>
        <Field label={t("Classification")}>{(id) => <Input id={id} value={value.classification} maxLength={60} onChange={(e) => set("classification", e.target.value)} />}</Field>
        <Field label={t("Detail level")}>{(id) => <Select id={id} className="w-full" value={value.detail} onChange={(e) => set("detail", e.target.value)}><option value="summary">{tx("Summary")}</option><option value="standard">{tx("Standard")}</option><option value="detailed">{tx("Detailed")}</option></Select>}</Field>
        <Field label={t("Language")}>{(id) => <Select id={id} className="w-full" value={value.language} onChange={(e) => set("language", e.target.value)}><option value="en">English</option><option value="id">Bahasa Indonesia</option></Select>}</Field>
      </div>
      <Checks label={t("Output format")} options={["pdf", "docx", "json"]} value={value.formats} onChange={(v) => set("formats", v)} name={(k) => k.toUpperCase()} />
      <details className="text-[13px]">
        <summary className="cursor-pointer text-soft">{tx("Intelligence sources (")}{value.sources.length || "all"})</summary>
        <div className="mt-2 max-h-48 overflow-y-auto rounded border border-line p-2.5"><Checks label={t("None selected: all sources")} options={meta.sources.map((s) => s.key)} value={value.sources} onChange={(v) => set("sources", v)} name={(k) => meta.sources.find((s) => s.key === k)?.name ?? k} /></div>
      </details>
    </>
  );
}

/** The options of a report whose content follows from its subject. */
export function OutputFields({ value, onChange }: { value: ReportConfig; onChange: (v: ReportConfig) => void }) {
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <Field label={t("Language")}>{(id) => <Select id={id} className="w-full" value={value.language} onChange={(e) => onChange({ ...value, language: e.target.value })}><option value="en">English</option><option value="id">Bahasa Indonesia</option></Select>}</Field>
      <Field label={t("Detail level")}>{(id) => <Select id={id} className="w-full" value={value.detail} onChange={(e) => onChange({ ...value, detail: e.target.value })}><option value="summary">{tx("Summary")}</option><option value="standard">{tx("Standard")}</option><option value="detailed">{tx("Detailed")}</option></Select>}</Field>
      <Checks label={t("Output format")} options={["pdf", "docx"]} value={value.formats} onChange={(formats) => onChange({ ...value, formats })} name={(k) => k.toUpperCase()} />
    </div>
  );
}

export interface Preset { category: string; window_days: number; config: Partial<ReportConfig>; title: string }
const isoDay = (offset: number) => new Date(Date.now() - offset * 86400000).toISOString().slice(0, 10);

export function ReportForm({ compact, preset }: { compact?: boolean; preset?: Preset }) {
  const router = useRouter();
  const qc = useQueryClient();
  const toast = useToast();
  const { data: meta, error } = useReportMeta();
  const [title, setTitle] = useState(preset?.title ?? "");
  const [category, setCategory] = useState(preset?.category ?? "weekly");
  const [start, setStart] = useState(isoDay(preset?.window_days ?? 7));
  const [end, setEnd] = useState(isoDay(0));
  const [language, setLanguage] = useReportLanguage();
  const [chosen, setChosen] = useState<Partial<ReportConfig>>(preset?.config ?? {});
  const config: ReportConfig = { ...REPORT_DEFAULTS, language, ...chosen };
  const setConfig = (v: ReportConfig) => { setChosen(v); if (v.language !== config.language) setLanguage(v.language); };
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<Error | null>(null);
  if (error) return <ErrorNote error={error} />;
  if (!meta) return <Loading />;
  const picked = meta.categories.find((c) => c.key === category), indonesian = config.language === "id";
  const autoTitle = `${(indonesian ? picked?.label_id : picked?.label) ?? ""}, ${start} ${indonesian ? "s.d." : "to"} ${end}`;
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setProblem(null);
    try {
      const today = isoDay(0);
      const r = await api<Report>("POST", "/reports", { ...config, title: title.trim() || autoTitle, category, start: `${start}T00:00:00Z`, end: end >= today ? new Date().toISOString() : `${end}T23:59:59Z` });
      await qc.invalidateQueries({ queryKey: ["reports"] });
      toast(t("Report generation started"));
      router.push(`/reports/${r.id}`);
    } catch (err) {
      setProblem(err as Error);
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label={t("Report title")}>{(id) => <Input id={id} value={title} maxLength={160} minLength={3} placeholder={autoTitle} onChange={(e) => setTitle(e.target.value)} />}</Field>
      <Field label={t("Report category")}>{(id) => <Select id={id} className="w-full" value={category} onChange={(e) => setCategory(e.target.value)}>{meta.categories.map((c) => <option key={c.key} value={c.key}>{ts(c.label)}</option>)}</Select>}</Field>
      <div className="grid grid-cols-2 gap-3">
        <Field label={t("Start date")}>{(id) => <Input id={id} type="date" required max={end} value={start} onChange={(e) => setStart(e.target.value)} />}</Field>
        <Field label={t("End date")}>{(id) => <Input id={id} type="date" required min={start} max={isoDay(0)} value={end} onChange={(e) => setEnd(e.target.value)} />}</Field>
      </div>
      <ConfigFields value={config} onChange={setConfig} meta={meta} compact={compact} />
      {problem && <ErrorNote error={problem} />}
      <Button type="submit" variant="primary" size="md" busy={busy} disabled={!config.formats.length} className="w-full sm:w-auto"><FilePlus2 className="size-4" aria-hidden />{tx("Generate Report")}</Button>
    </form>
  );
}
