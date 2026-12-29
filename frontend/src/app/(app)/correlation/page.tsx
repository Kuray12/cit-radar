"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { GitMerge, Search } from "lucide-react";
import { useState } from "react";
import { EvidenceItems, Graph } from "@/components/intel/graph";
import { Gate, useMe } from "@/components/shell/me";
import { Button, DataTable, Empty, ErrorNote, Input, Loading, PageHeader, Pager, Panel, Select, StatusBadge, TextLink } from "@/components/ui";
import { api, get, type Query } from "@/lib/api";
import { defang, human, num } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { EvidenceLink, Page as Paged } from "@/lib/types";

interface End { type: string; id: number; title: string; path: string }
interface Rel { id: number; rel_type: string; basis_label: string; confidence: string; src: End | null; dst: End | null; evidence: EvidenceLink[] }
interface Overview { total: number; kinds: { src_type: string; rel_type: string; dst_type: string; basis: string; basis_label: string; total: number; high: number; medium: number; low: number }[] }
interface Found { groups: { type: string; label: string; items: { title: string; path: string }[] }[] }

const End = ({ e }: { e: End | null }) => (e ? <><TextLink href={e.path} className="break-words">{["ioc", "phishing"].includes(e.type) ? defang(e.title) : e.title}</TextLink><div className="text-xs text-dim">{human(e.type)}</div></> : <span className="text-dim">{tx("Removed by retention")}</span>);

function Explorer() {
  const [q, setQ] = useState("");
  const [term, setTerm] = useState("");
  const [root, setRoot] = useState<{ type: string; id: string; title: string } | null>(null);
  const [depth, setDepth] = useState(2);
  const { data, error } = useQuery({ queryKey: ["search", term], enabled: term.length > 1, queryFn: () => get<Found>("/search", { q: term }) });
  return (
    <Panel title={t("Relationship explorer")} className="mb-3" action={<Select aria-label={t("Graph depth")} value={depth} onChange={(e) => setDepth(Number(e.target.value))}><option value={1}>{tx("1 step")}</option><option value={2}>{tx("2 steps")}</option><option value={3}>{tx("3 steps")}</option></Select>}>
      <form className="mb-3 flex gap-2" onSubmit={(e) => { e.preventDefault(); setTerm(q.trim()); setRoot(null); }}>
        <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("CVE, actor, malware, campaign, IOC…")} aria-label={t("Record to explore")} /><Button type="submit" variant="primary"><Search className="size-4" aria-hidden />{tx("Find")}</Button>
      </form>
      {error && <ErrorNote error={error} />}
      {!root && data && (data.groups.length ? <div className="flex flex-wrap gap-2">{data.groups.flatMap((g) => g.items.map((i) => <Button key={i.path} onClick={() => setRoot({ type: g.type, id: i.path.split("/").at(-1) ?? "", title: i.title })} className="max-w-72"><span className="truncate">{i.title}</span><span className="text-xs text-dim">{g.label}</span></Button>))}</div> : <Empty title={t("No record matches")} />)}
      {root && <><p className="mb-2 text-[13px]">{tx("Showing")} <strong>{root.title}</strong> <button type="button" className="ml-2 text-cyan hover:underline" onClick={() => setRoot(null)}>{tx("Choose another record")}</button></p><Graph type={root.type} id={root.id} depth={depth} /></>}
      {!root && !data && <p className="text-[13px] text-soft">{tx("Search for a record to see what it is connected to, and on what evidence.")}</p>}
    </Panel>
  );
}

function View() {
  const { can } = useMe();
  const { busy, run } = useAction("correlation", "relationships");
  const [f, setF] = useState<{ page: number; basis: string; confidence: string }>({ page: 1, basis: "", confidence: "" });
  const overview = useQuery({ queryKey: ["correlation"], queryFn: () => get<Overview>("/correlation/overview") });
  const { data, error } = useQuery({ queryKey: ["relationships", f], queryFn: () => get<Paged<Rel>>("/correlation/relationships", f as Query), placeholderData: (p) => p });
  const bases = [...new Map((overview.data?.kinds ?? []).map((k) => [k.basis, k.basis_label]))];
  return (
    <>
      <PageHeader title={t("Intelligence Correlation")} description={t("Links between records. Each link has a stated basis, stored evidence and a confidence level. Similar keywords never create a link.")}
        actions={can("correlation.run") && <Button busy={busy === "run"} onClick={() => void run("run", () => api("POST", "/correlation/run"), t("Correlation queued"))}><GitMerge className="size-4" aria-hidden />{tx("Run correlation")}</Button>} />
      <Explorer />
      <Panel title={t("Relationship types ({0} links)", num(overview.data?.total))} className="mb-3">
        {overview.error ? <ErrorNote error={overview.error} /> : !overview.data ? <Loading /> : !overview.data.total ? <Empty title={t("No relationships yet")}>{tx("Correlation runs after each synchronization.")}</Empty> : (
          <DataTable rows={overview.data.kinds} rowKey={(k) => k.src_type + k.rel_type + k.dst_type + k.basis} columns={[
            { key: "k", head: t("Relationship"), cell: (k) => `${human(k.src_type)} ${human(k.rel_type).toLowerCase()} ${human(k.dst_type).toLowerCase()}` }, { key: "b", head: t("Basis"), cell: (k) => ts(k.basis_label) },
            { key: "h", head: t("High"), right: true, cell: (k) => num(k.high) }, { key: "m", head: t("Medium"), right: true, cell: (k) => num(k.medium) }, { key: "l", head: t("Low"), right: true, cell: (k) => num(k.low) }, { key: "t", head: t("Total"), right: true, cell: (k) => num(k.total) }]} />
        )}
      </Panel>
      <Panel title={t("All relationships")} action={<div className="flex flex-wrap gap-2">
        <Select aria-label={t("Basis")} className="max-w-64" value={f.basis} onChange={(e) => setF({ ...f, basis: e.target.value, page: 1 })}><option value="">{tx("Any basis")}</option>{bases.map(([k, l]) => <option key={k} value={k}>{ts(l)}</option>)}</Select>
        <Select aria-label={t("Confidence")} value={f.confidence} onChange={(e) => setF({ ...f, confidence: e.target.value, page: 1 })}><option value="">{tx("Any confidence")}</option><option value="high">{tx("High")}</option><option value="medium">{tx("Medium")}</option><option value="low">{tx("Low")}</option></Select></div>}>
        {error ? <ErrorNote error={error} /> : !data ? <Loading /> : <>
          <DataTable rows={data.items} rowKey={(r) => r.id} columns={[{ key: "s", head: t("First record"), className: "min-w-40", cell: (r) => <End e={r.src} /> }, { key: "r", head: t("Relationship"), cell: (r) => human(r.rel_type) }, { key: "d", head: t("Second record"), className: "min-w-40", cell: (r) => <End e={r.dst} /> }, { key: "c", head: t("Confidence"), cell: (r) => <StatusBadge value={r.confidence} /> }, { key: "e", head: t("Basis and evidence"), className: "min-w-64", cell: (r) => <>{ts(r.basis_label)}<EvidenceItems items={r.evidence} /></> }]} />
          <Pager page={f.page} size={data.size} total={data.total} onPage={(page) => setF({ ...f, page })} /></>}
      </Panel>
    </>
  );
}
export default function Page() { return <Gate perm="intel.read"><View /></Gate>; }
