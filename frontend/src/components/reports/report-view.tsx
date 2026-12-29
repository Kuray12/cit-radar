"use client";

import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, CheckCircle2, Circle, Download, Loader2, XCircle } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { get, url } from "@/lib/api";
import { bytes, dateTime, day, human, safeUrl } from "@/lib/format";
import type { Finding, Investigation, ReportFull } from "@/lib/types";
import { buttonClass, DataTable, Empty, ErrorNote, ExtLink, KV, Loading, Panel, Select, SeverityBadge, StatusBadge, TextLink } from "../ui";
import { DossierView, Rich } from "./dossier";
import { sectionLabel, useReportMeta } from "./report-form";

function Stages({ r }: { r: ReportFull }) {
  const { data: meta } = useReportMeta();
  const done = new Map(r.stages.map((s) => [s.name, s]));
  const names = meta?.stages ?? r.stages.map((s) => s.name);
  return (
    <ol className="space-y-2 text-[13px]">
      {names.map((n) => {
        const s = done.get(n), now = r.status === "running" && r.stage === n && !s;
        const Icon = s ? CheckCircle2 : now ? Loader2 : r.status === "failed" && r.stage === n ? XCircle : Circle;
        return <li key={n} className="flex gap-2"><Icon className={`mt-0.5 size-4 shrink-0 ${s ? "text-healthy" : now ? "animate-spin text-cyan" : r.status === "failed" && r.stage === n ? "text-critical" : "text-dim"}`} aria-hidden /><span><span className="font-medium">{human(n)}</span>{s?.detail && <span className="block text-xs text-soft">{s.detail}</span>}</span></li>;
      })}
    </ol>
  );
}

function FindingCard({ f }: { f: Finding }) {
  return (
    <details id={f.id} className="rounded border border-line px-3 py-2 open:border-line-2">
      <summary className="flex cursor-pointer flex-wrap items-center gap-2 text-[13px]"><span className="text-xs text-dim">{f.id}</span><span className="min-w-0 flex-1 font-medium break-words">{f.title}</span><SeverityBadge value={f.severity} /><StatusBadge value={f.confidence} label={`${human(f.confidence)} confidence`} /></summary>
      <div className="mt-2.5 space-y-2.5">
        {f.sentence && <p className="text-[13px]">{f.sentence}</p>}
        {f.description && <p className="text-[13px] text-[#d5e6f2]">{f.description}</p>}
        <KV items={[["Source", <>{f.source}{safeUrl(f.url) && <>, <ExtLink href={safeUrl(f.url)}>{f.url}</ExtLink></>}</>], ["Claim", <StatusBadge key="c" value={f.claim} />], ["Validation", <StatusBadge key="v" value={f.validation_status} />], ["First seen", dateTime(f.first_seen)], ["Last updated", dateTime(f.last_updated)], ["Record", f.path ? <TextLink key="p" href={f.path}>Open in CIT RADAR</TextLink> : null],
          ["Link to subject", f.link?.path.length ? <ol key="l" className="space-y-0.5">{f.link.path.map((p, i) => <li key={i}>{p.direction === "out" ? `${p.from} → ${human(p.rel)} → ${p.to}` : `${p.to} → ${human(p.rel)} → ${p.from}`} <span className="text-dim">({p.basis}, {p.confidence} confidence{p.source && `, ${p.source}`})</span></li>)}</ol> : null],
          ["Evidence", f.evidence.length ? <ul key="e" className="space-y-0.5">{f.evidence.map((e, i) => <li key={i}>{e.source}{safeUrl(e.url) && <>: <ExtLink href={safeUrl(e.url)}>{e.url}</ExtLink></>}</li>)}</ul> : null],
          ["Relationships", f.relationships.length ? <ul key="r" className="space-y-0.5">{f.relationships.map((x, i) => <li key={i}>{human(x.rel_type)} {x.title} <span className="text-dim">({x.basis}, {x.confidence} confidence)</span></li>)}</ul> : null]]} />
      </div>
    </details>
  );
}

const LOOKUP: Record<string, string> = { found: "text-healthy", error: "text-critical", not_found: "text-soft", skipped: "text-dim" };
function Case({ data }: { data: Investigation }) {
  const linked = Object.entries(data.linked).sort((a, b) => b[1].linked - a[1].linked);
  return (
    <>
      {data.lookups.length > 0 && <Panel title="Connector answers"><DataTable rows={data.lookups} rowKey={(x) => `${x.source}:${x.subject}:${x.detail}`} columns={[
        { key: "s", head: "Source", cell: (x) => (safeUrl(x.url) ? <ExtLink href={safeUrl(x.url)}>{x.source}</ExtLink> : x.source) }, { key: "q", head: "Subject", cell: (x) => <span className="break-all">{x.subject}</span> },
        { key: "r", head: "Result", cell: (x) => <span className={LOOKUP[x.status]}>{human(x.status)}</span> }, { key: "d", head: "Answer", cell: (x) => x.detail }]} /></Panel>}
      {linked.length > 0 && <Panel title="Directly linked records"><ul className="flex flex-wrap gap-2 text-[13px]">{linked.map(([k, v]) => <li key={k} className="rounded border border-line px-2.5 py-1">{human(k)} <span className="font-semibold">{v.linked}</span>{v.shown < v.linked && <span className="text-dim"> ({v.shown} in this report)</span>}</li>)}</ul></Panel>}
      {data.timeline.length > 0 && <Panel title="Timeline"><ol className="space-y-1.5 text-[13px]">{data.timeline.map((e, i) => <li key={i} className="grid grid-cols-[84px_minmax(0,1fr)] gap-3"><time className="text-dim">{day(e.date)}</time><span><span className="text-soft">{e.event}:</span> {e.title} <span className="text-xs text-dim">{e.finding}</span></span></li>)}</ol></Panel>}
    </>
  );
}

export function ReportView({ id }: { id: string }) {
  const [section, setSection] = useState("");
  const { data: r, error, refetch } = useQuery({ queryKey: ["report", Number(id)], queryFn: () => get<ReportFull>(`/reports/${id}`), refetchInterval: (q) => (q.state.data && ["completed", "failed"].includes(q.state.data.status) ? false : 2000) });
  if (error) return <ErrorNote error={error} retry={() => void refetch()} />;
  if (!r) return <Loading rows={10} />;
  const c = r.content;
  const findings = (c.findings ?? []).filter((f) => !section || f.section === section);
  const sections = [...new Set((c.findings ?? []).map((f) => f.section))];
  return (
    <>
      <Link href="/reports/history" className="mb-2 inline-flex items-center gap-1 text-[13px] text-soft hover:text-cyan"><ArrowLeft className="size-4" aria-hidden />Report History</Link>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div><h1 className="text-xl font-semibold break-words">{r.title}</h1><p className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-soft">{r.category_label}<StatusBadge value={r.status} />{r.status === "completed" && <><StatusBadge value={r.verification_status} /><StatusBadge value={r.correlation_status} /></>}</p></div>
        <div className="flex flex-wrap gap-2">{r.files.map((f) => <a key={f.format} href={url(`/reports/${r.id}/files/${f.format}`)} download className={buttonClass({ variant: f.format === "pdf" ? "primary" : "outline" })}><Download className="size-4" aria-hidden />{f.format.toUpperCase()} ({bytes(f.size)})</a>)}</div>
      </div>
      <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 space-y-3">
          {r.status === "failed" && <ErrorNote error={r.error ?? "The report failed"} />}
          {r.status !== "completed" ? r.status !== "failed" && <Panel><Empty title="The report is being generated">This page updates by itself. You can leave it.</Empty></Panel> : (
            <>
              <Panel title="Executive summary" action={<SeverityBadge value={r.severity} />}><p className="text-[13.5px] whitespace-pre-wrap"><Rich text={c.executive_summary} /></p></Panel>
              <Panel title="AI analysis">{c.ai.used ? <><p className="text-[13.5px] whitespace-pre-wrap">{c.ai.text}</p><p className="mt-2 text-xs text-dim">Written by {c.ai.model} from the findings below. References were checked.</p></> : <p className="text-[13px] text-soft">{c.ai.reason}</p>}</Panel>
              {c.dossiers?.map((d, i) => <DossierView key={i} d={d} prefix={c.dossiers!.length > 1 || !c.investigation} />)}
              {c.investigation && <Case data={c.investigation} />}
              <Panel title={`Findings (${findings.length})`} action={<Select aria-label="Section" value={section} onChange={(e) => setSection(e.target.value)}><option value="">All sections</option>{sections.map((s) => <option key={s} value={s}>{sectionLabel(s)}</option>)}</Select>}>
                {findings.length ? <div className="space-y-2">{findings.map((f) => <FindingCard key={f.id} f={f} />)}</div> : <Empty title="No findings matched the report's filters" />}
              </Panel>
              {c.risk.length > 0 && <Panel title="Risk assessment"><DataTable rows={c.risk} rowKey={(x) => x.finding} columns={[{ key: "f", head: "Finding", cell: (x) => `${x.finding} ${x.title}` }, { key: "l", head: "Likelihood", cell: (x) => human(x.likelihood) }, { key: "i", head: "Impact", cell: (x) => human(x.impact) }, { key: "r", head: "Risk", cell: (x) => <SeverityBadge value={x.risk} /> }, { key: "b", head: "Basis", cell: (x) => x.basis }]} /></Panel>}
              <Panel title="Recommendations"><ol className="space-y-2.5 text-[13.5px]">{c.recommendations.map((x, i) => <li key={i} className="flex gap-2.5"><SeverityBadge value={x.priority} /><span className="min-w-0">{x.text}{x.findings.length > 0 && <span className="block text-xs text-dim">{x.findings.join(", ")}</span>}</span></li>)}</ol></Panel>
            </>
          )}
        </div>
        <div className="space-y-3">
          <Panel title="Pipeline"><Stages r={r} /></Panel>
          {r.status === "completed" && <Panel title="Final validation"><ul className="space-y-2 text-[13px]">{r.validation.checks.map((k) => <li key={k.name} className="flex gap-2">{k.passed ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-healthy" aria-label="Passed" /> : <XCircle className="mt-0.5 size-4 shrink-0 text-critical" aria-label="Failed" />}<span>{human(k.name)}<span className="block text-xs text-soft">{k.detail}</span></span></li>)}</ul></Panel>}
          <Panel title="Details"><KV items={[[c.investigation ? "Evidence dates" : "Period", c.meta ? `${day(c.meta.start)} to ${day(c.meta.end)}` : null], ["Created", dateTime(r.created_at)], ["Completed", r.completed_at ? dateTime(r.completed_at) : null], ["Created by", r.created_by ?? "Schedule"], ["Sources", c.sources?.join(", ")]]} /></Panel>
        </div>
      </div>
    </>
  );
}
