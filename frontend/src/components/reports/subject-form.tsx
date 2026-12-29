"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { FileSearch } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { useReportLanguage } from "@/lib/stored";
import { api } from "@/lib/api";
import { cn, human } from "@/lib/format";
import type { Report } from "@/lib/types";
import { useToast } from "../providers";
import { Button, Check, ErrorNote, Field, Input, Select, Switch, Tabs, Textarea } from "../ui";
import { ReportForm, type Preset } from "./report-form";

interface SubjectInfo {
  value: string; error: string | null; type?: string; match?: "exact" | "partial" | "none"; records?: { type: string; title: string }[];
  connectors?: string[]; unavailable?: { name: string; reason: string }[];
}
const TYPES = [["auto", "Detect automatically"], ["cve", "CVE"], ["actor", "Threat actor"], ["campaign", "Campaign"], ["ioc", "IOC"]] as const;
type SubjectType = (typeof TYPES)[number][0];
const EXAMPLE: Record<SubjectType, string> = {
  auto: "CVE-2024-3400\nLockBit", cve: "CVE-2024-3400", actor: "APT29", campaign: "Operation or campaign name", ioc: "185.220.101.1, a domain, URL, e-mail or file hash",
};
const TYPE_LABEL: Record<string, string> = { cve: "CVE", ioc: "IOC", actor: "Threat actor", campaign: "Campaign", malware: "Malware", name: "Unknown name" };

function useSettled(value: string, ms: number) {
  const [settled, setSettled] = useState(value);
  useEffect(() => { const t = setTimeout(() => setSettled(value), ms); return () => clearTimeout(t); }, [value, ms]);
  return settled;
}

function Preview({ item, live }: { item: SubjectInfo; live: boolean }) {
  if (item.error) return <li className="rounded border border-line px-3 py-2 text-[13px] text-critical break-words">{item.error}</li>;
  const n = item.records?.length ?? 0;
  return (
    <li className="space-y-1 rounded border border-line px-3 py-2 text-[13px]">
      <p className="font-medium break-all">{item.value} <span className="font-normal text-soft">{TYPE_LABEL[item.type ?? ""] ?? human(item.type ?? "")}</span></p>
      <p className={n ? "text-soft" : "text-medium"}>
        {n ? `${item.match === "partial" ? "Partial matches" : "In the database"}: ${item.records!.map((r) => `${r.title} (${human(r.type).toLowerCase()})`).join(", ")}` : live && item.connectors?.length ? "Not in the database yet. The connectors will be asked." : "Not in the database, and no connector can be asked. The report will say so."}
      </p>
      {live && !!item.connectors?.length && <p className="text-soft">Will ask: {item.connectors.join(", ")}</p>}
      {live && !!item.unavailable?.length && <p className="text-xs text-dim">Not available: {item.unavailable.map((u) => `${u.name} (${u.reason})`).join(", ")}</p>}
    </li>
  );
}

/** Report about what the analyst types: a CVE, threat actor, campaign or indicator. */
export function SubjectForm({ compact, initial = "" }: { compact?: boolean; initial?: string }) {
  const router = useRouter();
  const qc = useQueryClient();
  const toast = useToast();
  const [input, setInput] = useState(initial);
  const [type, setType] = useState<SubjectType>("auto");
  const [title, setTitle] = useState("");
  const [formats, setFormats] = useState<string[]>(["pdf"]);
  const [language, setLanguage] = useReportLanguage();
  const [detail, setDetail] = useState("standard");
  const [live, setLive] = useState(true);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<Error | null>(null);
  const asked = useSettled(input.trim(), 450);
  const preview = useQuery({
    queryKey: ["report-subjects", asked, type], enabled: asked.length > 1, retry: false, staleTime: 30_000,
    queryFn: () => api<{ items: SubjectInfo[] }>("POST", "/reports/subjects", { subjects: [asked], subject_type: type }),
  });
  const items = asked.length > 1 ? preview.data?.items ?? [] : [];
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setProblem(null);
    try {
      const r = await api<Report>("POST", "/reports/investigations", { subjects: [input], subject_type: type, title: title.trim(), formats, language, detail, live });
      await qc.invalidateQueries({ queryKey: ["reports"] });
      toast("Investigation started");
      router.push(`/reports/${r.id}`);
    } catch (err) {
      setProblem(err as Error);
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="Subject type">{(id) => <Select id={id} className="w-full" value={type} onChange={(e) => setType(e.target.value as SubjectType)}>{TYPES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>}</Field>
      <Field label="CVE, threat actor, campaign or IOC" hint="Up to 5, one per line or separated by commas. Defanged values such as hxxp and [.] are accepted">
        {(id) => <Textarea id={id} rows={compact ? 3 : 4} required value={input} placeholder={EXAMPLE[type]} spellCheck={false} onChange={(e) => setInput(e.target.value)} />}
      </Field>
      {preview.error && asked.length > 1 ? <ErrorNote error={preview.error} /> : items.length > 0 && <ul aria-label="Recognized subjects" aria-live="polite" className={cn("space-y-2", preview.isFetching && "opacity-60")}>{items.map((x) => <Preview key={x.value} item={x} live={live} />)}</ul>}
      <div className="flex items-start justify-between gap-3 text-[13px]"><span>Ask connectors now<span className="block text-xs text-dim">The subject is sent to the sources listed above. Turn off to use collected data only.</span></span><Switch label="Ask connectors now" checked={live} onChange={setLive} /></div>
      <fieldset><legend className="mb-1.5 text-[13px] text-soft">Output format</legend><div className="flex gap-5">{["pdf", "docx"].map((f) => <Check key={f} checked={formats.includes(f)} onChange={(on) => setFormats(on ? [...formats, f] : formats.filter((x) => x !== f))}>{f.toUpperCase()}</Check>)}</div></fieldset>
      <div className={compact ? "grid grid-cols-2 gap-3" : "grid gap-4 sm:grid-cols-2"}>
        <Field label="Language">{(id) => <Select id={id} className="w-full" value={language} onChange={(e) => setLanguage(e.target.value)}><option value="en">English</option><option value="id">Bahasa Indonesia</option></Select>}</Field>
        <Field label="Detail level">{(id) => <Select id={id} className="w-full" value={detail} onChange={(e) => setDetail(e.target.value)}><option value="summary">Summary</option><option value="standard">Standard</option><option value="detailed">Detailed</option></Select>}</Field>
      </div>
      <Field label="Report title" hint="Optional">{(id) => <Input id={id} value={title} maxLength={160} onChange={(e) => setTitle(e.target.value)} />}</Field>
      {problem && <ErrorNote error={problem} />}
      <Button type="submit" variant="primary" size="md" busy={busy} disabled={!formats.length || input.trim().length < 2 || items.some((x) => x.error)} className="w-full sm:w-auto"><FileSearch className="size-4" aria-hidden />Generate Report</Button>
    </form>
  );
}

/** The two ways to make a report. */
export function ReportTabs({ compact, preset, formKey, subject }: { compact?: boolean; preset?: Preset; formKey?: number; subject?: string }) {
  const [tab, setTab] = useState<"period" | "subject">(subject !== undefined ? "subject" : "period");
  return (
    <>
      <Tabs label="Report type" value={tab} onChange={setTab} tabs={[["period", "By period"], ["subject", "By CVE, actor, campaign, IOC"]]} />
      {tab === "period" ? <ReportForm key={formKey} compact={compact} preset={preset} /> : <SubjectForm compact={compact} initial={subject} />}
    </>
  );
}
