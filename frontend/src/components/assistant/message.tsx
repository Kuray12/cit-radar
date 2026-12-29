"use client";

import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Bot, CheckCircle2, ChevronDown, Download, FileText, Loader2, UserRound, XCircle } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import Markdown from "react-markdown";
import { get, url } from "@/lib/api";
import { bytes, dateTime, human, safeUrl } from "@/lib/format";
import type { AnswerMeta, ChatMessage, Evidence, ReportFull, Step } from "@/lib/types";
import { useMe } from "../shell/me";
import { ExtLink, SeverityBadge, StatusBadge } from "../ui";

export function Steps({ steps, busy }: { steps: Step[]; busy?: boolean }) {
  return (
    <ul className="space-y-1.5 text-[12.5px] text-soft">
      {steps.map((s, i) => <li key={i} className="flex gap-2"><CheckCircle2 className="mt-0.5 size-4 shrink-0 text-healthy" aria-hidden /><span>{s.label} ({s.found})</span></li>)}
      {busy && <li className="flex gap-2"><Loader2 className="mt-0.5 size-4 shrink-0 animate-spin text-cyan" aria-hidden /><span>Working…</span></li>}
    </ul>
  );
}

/** Turn [E1] into a link to the evidence list. Other links in model output were removed by the server. */
function AnswerText({ text, evidence, scope }: { text: string; evidence: Evidence[]; scope: string }) {
  const refs = new Map(evidence.map((e) => [e.ref, e]));
  const source = text.replace(/\[(E\d+)\](?!\()/g, (all, ref: string) => (refs.has(ref) ? `[${ref}](#${ref})` : all));
  return (
    <div className="prose-ai">
      <Markdown disallowedElements={["img"]} components={{
        a: ({ href, children }) => {
          const e = refs.get(href?.slice(1) ?? "");
          return e ? <a href={`#${scope}-${e.ref}`} title={`${e.title} (${e.source})`} onClick={() => { const d = document.getElementById(`${scope}-evidence`); if (d instanceof HTMLDetailsElement) d.open = true; }} className="rounded bg-cyan/15 px-1 text-[11px] text-cyan hover:bg-cyan/30">{children}</a> : <span>{children}</span>;
        },
      }}>{source}</Markdown>
    </div>
  );
}

export function EvidenceList({ items, scope }: { items: Evidence[]; scope: string }) {
  return (
    <ul className="mt-2 space-y-2">
      {items.map((e) => (
        <li key={e.ref} id={`${scope}-${e.ref}`} className="rounded border border-line bg-bg/50 p-2 text-xs target:border-cyan">
          <div className="flex items-start gap-1.5"><span className="font-medium text-cyan">{e.ref}</span><span className="min-w-0 flex-1 break-words">{e.path ? <Link href={e.path} className="hover:text-cyan">{e.title}</Link> : e.title}</span></div>
          <div className="mt-1 flex flex-wrap items-center gap-1.5 text-dim"><StatusBadge value={e.claim} /><span>{e.source}</span>{e.published_at && <span>{dateTime(e.published_at)}</span>}</div>
          {safeUrl(e.url) && <div className="mt-1 line-clamp-1"><ExtLink href={safeUrl(e.url)}>{e.url}</ExtLink></div>}
        </li>
      ))}
    </ul>
  );
}

function ReportCard({ report, lang }: { report: NonNullable<AnswerMeta["report"]>; lang?: string }) {
  const { can } = useMe();
  const idn = lang === "id";
  const { data, error } = useQuery({
    queryKey: ["report", report.id], enabled: can("reports.read"), queryFn: () => get<ReportFull>(`/reports/${report.id}`),
    refetchInterval: (q) => (q.state.error || ["completed", "failed"].includes(q.state.data?.status ?? "") ? false : 2500),
  });
  if (error) return <p className="text-xs text-dim">{idn ? "Laporan ini sudah tidak tersedia." : "This report is no longer available."}</p>;
  if (!data || data.status === "queued" || data.status === "running") {
    return (
      <div className="space-y-1.5 rounded-md border border-line-2 bg-bg/50 p-2.5 text-[12.5px]">
        {data?.stages.map((s) => <p key={s.name} className="flex gap-2 text-soft"><CheckCircle2 className="mt-0.5 size-4 shrink-0 text-healthy" />{human(s.name)}: {s.detail}</p>)}
        <p className="flex gap-2"><Loader2 className="size-4 animate-spin text-cyan" />{idn ? "Menyusun laporan" : "Generating the report"}{data?.stage ? `: ${human(data.stage)}` : ""}…</p>
      </div>
    );
  }
  if (data.status === "failed") return <p className="flex gap-2 text-[12.5px]"><XCircle className="size-4 shrink-0 text-critical" />{idn ? "Laporan gagal dibuat" : "The report failed"}: {data.error}</p>;
  const findings = data.content.findings;
  const kev = findings.filter((f) => f.section === "kev").length;
  return (
    <div className="space-y-3">
      {data.files.map((f) => (
        <a key={f.format} href={url(`/reports/${data.id}/files/${f.format}`)} download className="flex items-center gap-2.5 rounded-lg border border-line-2 bg-[#0b2338] p-2 hover:border-cyan">
          <span className="grid size-8 shrink-0 place-items-center rounded bg-critical text-[9px] font-bold text-white"><FileText className="size-4" aria-hidden />{f.format.toUpperCase()}</span>
          <span className="min-w-0 flex-1"><span className="block truncate text-[12.5px]">{f.filename}</span><span className="text-[11px] text-soft">{bytes(f.size)}</span></span>
          <span className="grid size-8 place-items-center rounded border border-line-2 text-cyan"><Download className="size-4" aria-label="Download" /></span>
        </a>
      ))}
      <div className="text-[12.5px]">
        <p className="mb-1.5 flex items-center gap-2 font-semibold">{idn ? "Ringkasan" : "Summary"}: <SeverityBadge value={data.severity} /></p>
        <ul className="space-y-0.5 text-[#d5e6f2]">
          <li>{idn ? "Temuan" : "Findings"}: {findings.length}</li>
          <li>Critical: {findings.filter((f) => f.severity === "critical").length}</li>
          {kev > 0 && <li>CISA KEV: {kev}</li>}
          <li>{idn ? "Validasi" : "Validation"}: {data.validation.checks.filter((c) => c.passed).length}/{data.validation.checks.length}</li>
        </ul>
      </div>
      <Link href={`/reports/${data.id}`} className="mx-auto flex w-fit items-center gap-2 rounded-md border border-cyan/60 px-3.5 py-1.5 text-[13px] text-cyan hover:bg-cyan/10">{idn ? "Lihat Detail Report" : "View Report Details"} <ArrowRight className="size-4" aria-hidden /></Link>
    </div>
  );
}

function Assistant({ m }: { m: ChatMessage }) {
  const [more, setMore] = useState(false);
  const { meta } = m;
  const evidence = meta.evidence ?? [];
  const cited = new Set(meta.validation?.cited);
  const shown = evidence.filter((e) => cited.has(e.ref) || meta.mode !== "ai");
  const scope = `m${m.id}`;
  const long = m.content.length > 1400;
  return (
    <div className="min-w-0 flex-1 space-y-3 rounded-lg border border-line-2 bg-[linear-gradient(180deg,#0d2a40e6,#0a2135e6)] p-3">
      {!!meta.steps?.length && <Steps steps={meta.steps} />}
      <div className={long && !more ? "relative max-h-80 overflow-hidden" : ""}>
        <AnswerText text={m.content} evidence={evidence} scope={scope} />
        {long && !more && <button type="button" onClick={() => setMore(true)} className="absolute inset-x-0 bottom-0 flex items-end justify-center gap-1 bg-[linear-gradient(transparent,#0b2439_70%)] pt-14 pb-1 text-[13px] text-cyan">Show all <ChevronDown className="size-4" aria-hidden /></button>}
      </div>
      {meta.report && <ReportCard report={meta.report} lang={meta.language} />}
      {evidence.length > 0 && (
        <div className="space-y-1.5 border-t border-line pt-2 text-xs text-soft">
          <p className="flex flex-wrap items-center gap-1.5">Confidence <StatusBadge value={meta.confidence ?? "low"} />{meta.mode === "evidence_only" ? <span>Collected evidence, no AI analysis</span> : meta.model && <span>{meta.model}</span>}</p>
          {!!meta.validation?.unsupported_identifiers.length && <p className="text-medium">Not found in the evidence: {meta.validation.unsupported_identifiers.join(", ")}</p>}
          {!!meta.limitations?.length && <details><summary className="cursor-pointer">Limitations ({meta.limitations.length})</summary><ul className="mt-1 list-disc space-y-0.5 pl-4">{meta.limitations.map((l) => <li key={l}>{l}</li>)}</ul></details>}
          {!!meta.related?.length && <details><summary className="cursor-pointer">Related findings ({meta.related.length})</summary><ul className="mt-1 space-y-0.5">{meta.related.map((r) => <li key={r.path}><Link href={r.path} className="text-cyan hover:underline">{r.title}</Link></li>)}</ul></details>}
          <details id={`${scope}-evidence`}><summary className="cursor-pointer">Evidence and sources ({shown.length})</summary><EvidenceList items={shown} scope={scope} /></details>
        </div>
      )}
    </div>
  );
}

export function Message({ m }: { m: ChatMessage }) {
  if (m.role === "user") {
    return (
      <div className="flex justify-end gap-2">
        <p className="max-w-[85%] rounded-lg bg-[#123a50] px-3 py-2 text-[13px] break-words whitespace-pre-wrap">{m.content}</p>
        <span className="grid size-7 shrink-0 place-items-center rounded-full bg-[#0f7f9a]" aria-hidden><UserRound className="size-4" /></span>
      </div>
    );
  }
  return <div className="flex gap-2"><BotAvatar /><Assistant m={m} /></div>;
}
export const BotAvatar = () => <span className="grid size-8 shrink-0 place-items-center rounded-full bg-[linear-gradient(160deg,#22b8ea,#0a6fae)] text-[#02131f]" aria-hidden><Bot className="size-5" /></span>;
