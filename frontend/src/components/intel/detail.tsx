"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Bot, Copy, ExternalLink } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { api, get } from "@/lib/api";
import { dateTime, day, defang, human, num, pct, safeUrl } from "@/lib/format";
import type { IntelDetail, Relationship } from "@/lib/types";
import { EvidenceList } from "../assistant/message";
import { useToast } from "../providers";
import { useMe } from "../shell/me";
import { Badge, Button, buttonClass, DataTable, Empty, ErrorNote, ExtLink, KV, Loading, Panel, SeverityBadge, StatusBadge, TextLink } from "../ui";
import { EvidenceItems, Graph } from "./graph";
import { MODULES } from "./modules";

type Row = Record<string, unknown>;
const rows = (v: unknown): Row[] => (Array.isArray(v) ? (v as Row[]) : []);
const str = (v: unknown) => (v === null || v === undefined ? "" : String(v));
const strings = (v: unknown) => (Array.isArray(v) ? v.map(String) : []);
const chips = (v: unknown) => { const x = strings(v); return x.length ? <span className="flex flex-wrap gap-1">{x.slice(0, 60).map((c) => <Badge key={c}>{c}</Badge>)}</span> : null; };
const when = (v: unknown) => (v ? dateTime(str(v)) : null);

/** Facts shown for each record type; empty values are left out. */
function facts(d: IntelDetail): [string, React.ReactNode][] {
  const common: [string, React.ReactNode][] = [["Severity", <SeverityBadge key="s" value={d.severity} />], ["Confidence", <StatusBadge key="c" value={d.confidence} />], ["First seen", when(d.first_seen)], ["Last seen", when(d.last_seen)]];
  const verified: [string, React.ReactNode] = ["Verification", d.verification ? <StatusBadge key="v" value={str(d.verification)} /> : null];
  switch (d.type) {
    case "vulnerability": return [
      ["Severity", <SeverityBadge key="s" value={d.severity} />], ["CVSS v3", d.cvss_v3_score ? `${str(d.cvss_v3_score)} ${str(d.cvss_v3_vector)}` : null], ["CVSS v4", d.cvss_v4_score ? `${str(d.cvss_v4_score)} ${str(d.cvss_v4_vector)}` : null],
      ["EPSS", d.epss_score !== null ? `${pct(d.epss_score as number, 2)} (percentile ${pct(d.epss_percentile as number)})` : "Not scored"], ["CISA KEV", d.is_kev ? <Badge key="k" color="var(--color-critical)">Known exploited</Badge> : "Not listed"],
      ["Exploit reference", d.has_exploit ? "Recorded, see below" : "None recorded"], ["CWE", chips(d.cwes)], ["Published", when(d.published_at)], ["Modified", when(d.modified_at)], ["Status", str(d.status)]];
    case "advisory": return [...common, ["CVE", d.cve_id ? <TextLink key="c" href={`/vulnerabilities/${str(d.cve_id)}`}>{str(d.cve_id)}</TextLink> : null], ["CVSS", str(d.cvss_score)], ["Ecosystems", chips(d.ecosystems)], ["Published", when(d.published_at)], ["Withdrawn", when(d.withdrawn_at)]];
    case "victim": return [...common, verified, ["Group", <TextLink key="g" href={`/ransomware/groups/${str(d.group_id)}`}>{str(d.group_name)}</TextLink>], ["Country", str(d.country_name)], ["Sector", str(d.sector)], ["Website", d.website ? defang(str(d.website)) : null], ["Published", when(d.observed_at)]];
    case "phishing": return [...common, verified, ["Type", human(str(d.indicator_type))], ["Domain", d.domain ? defang(str(d.domain)) : null], ["Impersonated brand", str(d.brand)], ["Status", str(d.status)], ["Hosting IP", str(d.hosting_ip)], ["Hosting country", str(d.hosting_country)], ["Sources", chips(d.sources)]];
    case "incident": return [...common, verified, ["Type", human(str(d.kind))], ["Date", when(d.occurred_at)], ["Country", str(d.country_name)], ["Sector", str(d.sector)], ["Organization", str(d.victim)], ["Domain", d.domain ? defang(str(d.domain)) : null], ["Records affected", d.records_affected ? num(d.records_affected as number) : null], ["Data", chips(d.data_classes)]];
    case "ioc": return [...common, ["Type", str(d.ioc_type).toUpperCase()], ["Reputation", <StatusBadge key="r" value={str(d.reputation)} />], ["Malware", str(d.malware)], ["Threat", str(d.threat_label)], ["Country", d.country_name ? `${str(d.country_name)} (${d.location_kind === "source_ip" ? "IP geolocation, not proof of the attacker's location" : human(str(d.location_kind)).toLowerCase()})` : null], ["Network", str(d.asn)], ["Tags", chips(d.tags)], ["Sources", chips(d.sources)]];
    case "actor": return [["MITRE ID", str(d.mitre_id)], ["Kind", human(str(d.kind))], ["Aliases", chips(d.aliases)], ["Attribution", d.attribution ? <span key="a">{str(d.attribution)} <StatusBadge value={str(d.attribution_confidence)} label={`${human(str(d.attribution_confidence))} confidence`} /> <span className="text-dim">as reported by the source, not established fact</span></span> : "Not stated"], ["Target sectors", chips(d.target_sectors)], ["Target countries", chips(d.target_countries)], ["First activity", when(d.first_seen)], ["Last activity", when(d.last_seen)]];
    case "news": return [["Source", human(d.source_key)], ["Category", human(str(d.category))], ["Published", when(d.published_at)], ["Author", str(d.author)], ["AI summary", d.ai_summary ? str(d.ai_summary) : null]];
    case "campaign": case "malware": case "ransomware_group": return [...common, ["MITRE ID", str(d.mitre_id)], ["Kind", d.kind ? human(str(d.kind)) : null], ["Aliases", chips(d.aliases)], ["Claimed victims", d.victim_count !== undefined ? num(d.victim_count as number) : null], ["Target sectors", chips(d.target_sectors)], ["Target countries", chips(d.target_countries)]];
    default: return common;
  }
}

function Relations({ items }: { items: Relationship[] }) {
  const [all, setAll] = useState(false);
  if (!items.length) return <p className="text-[13px] text-soft">No source links this record to another one.</p>;
  return (
    <>
      <DataTable rows={all ? items : items.slice(0, 15)} rowKey={(r) => r.id} columns={[
        { key: "rel", head: "Relationship", cell: (r) => <span className="whitespace-nowrap">{r.direction === "out" ? human(r.rel_type) : `${human(r.rel_type)} (incoming)`}</span> },
        { key: "to", head: "Record", className: "min-w-40", cell: (r) => <><TextLink href={r.path} className="break-words">{["ioc", "phishing"].includes(r.type) ? defang(r.title) : r.title}</TextLink><div className="text-xs text-dim">{human(r.type)}</div></> },
        { key: "conf", head: "Confidence", cell: (r) => <StatusBadge value={r.confidence} /> },
        { key: "ev", head: "Basis and evidence", className: "min-w-64", cell: (r) => <><p>{r.basis_label}</p><EvidenceItems items={r.evidence} /></> },
      ]} />
      {items.length > 15 && !all && <Button className="mt-2" onClick={() => setAll(true)}>Show all {items.length}</Button>}
    </>
  );
}

function VulnerabilityExtra({ d }: { d: IntelDetail }) {
  const kev = d.kev as Row | null, exploits = rows(d.exploits), epss = rows(d.epss_history);
  return (
    <>
      {kev && <Panel title="CISA Known Exploited Vulnerabilities"><KV items={[["Name", str(kev.name)], ["Added", day(str(kev.date_added))], ["Due date", kev.due_date ? day(str(kev.due_date)) : null], ["Used by ransomware", kev.known_ransomware ? "Known" : "Not known"], ["Required action", str(kev.required_action)]]} /></Panel>}
      <Panel title="Affected products">
        {!rows(d.products).length ? <p className="text-[13px] text-soft">The source lists no products yet.</p> : (
          <div className="max-h-80 overflow-y-auto"><DataTable rows={rows(d.products)} rowKey={(r) => JSON.stringify(r)} columns={[{ key: "v", head: "Vendor", cell: (r) => human(str(r.vendor)) }, { key: "p", head: "Product", cell: (r) => human(str(r.product)) }, { key: "a", head: "Affected versions", cell: (r) => strings(r.affected).join("; ") || "—" }, { key: "f", head: "Patched version", cell: (r) => strings(r.fixed).join("; ") || "—" }]} /></div>
        )}
      </Panel>
      {exploits.length > 0 && <Panel title="Exploit references"><p className="mb-2 text-xs text-dim">Listed in Exploit-DB. CIT RADAR stores the reference only, never the exploit code.</p><DataTable rows={exploits} rowKey={(r) => str(r.edb_id)} columns={[{ key: "id", head: "EDB", cell: (r) => <ExtLink href={safeUrl(r.url)}>{str(r.edb_id)}</ExtLink> }, { key: "t", head: "Title", cell: (r) => str(r.title) }, { key: "p", head: "Platform", cell: (r) => str(r.platform) }, { key: "v", head: "Verified", cell: (r) => (r.verified ? "Yes" : "No") }, { key: "d", head: "Published", cell: (r) => day(str(r.published)) }]} /></Panel>}
      {epss.length > 1 && <Panel title="EPSS history"><DataTable rows={[...epss].reverse()} rowKey={(r) => str(r.date)} columns={[{ key: "d", head: "Date", cell: (r) => day(str(r.date)) }, { key: "s", head: "Score", right: true, cell: (r) => pct(r.score as number, 2) }, { key: "p", head: "Percentile", right: true, cell: (r) => pct(r.percentile as number) }]} /></Panel>}
    </>
  );
}

function ActorExtra({ d }: { d: IntelDetail }) {
  const parts = d.score_components as Record<string, number>, weights = d.score_weights as Record<string, { weight: number; label: string }>;
  return (
    <Panel title={`CIT RADAR score: ${Number(d.activity_score).toFixed(1)}`}>
      <p className="mb-2 text-[13px] text-soft">{str(d.score_formula)}</p>
      <DataTable rows={Object.entries(weights)} rowKey={([k]) => k} columns={[{ key: "l", head: "Component", cell: ([, w]) => w.label }, { key: "c", head: "Count", right: true, cell: ([k]) => num(parts[k] ?? 0) }, { key: "w", head: "Weight", right: true, cell: ([, w]) => w.weight }]} />
    </Panel>
  );
}

function Techniques({ value }: { value: unknown }) {
  const items = rows(value);
  if (!items.length) return null;
  return <Panel title={`Techniques (${items.length})`}><div className="flex max-h-60 flex-wrap gap-1.5 overflow-y-auto">{items.map((t) => { const id = str(t.id ?? t.technique_id); return <a key={id + str(t.name)} href={`https://attack.mitre.org/techniques/${encodeURIComponent(id).replace(".", "/")}/`} target="_blank" rel="noopener noreferrer" className="rounded border border-line-2 px-2 py-0.5 text-xs hover:border-cyan" title={str(t.name)}>{id} {str(t.name)}</a>; })}</div></Panel>;
}

export function DetailView({ module, ident }: { module: string; ident: string }) {
  const { can } = useMe();
  const qc = useQueryClient();
  const toast = useToast();
  const key = ["intel-detail", module, ident];
  const { data: d, error, refetch } = useQuery({ queryKey: key, queryFn: () => get<IntelDetail>(`/intel/${module}/${encodeURIComponent(ident)}`) });
  const [busy, setBusy] = useState("");
  if (error) return <ErrorNote error={error} retry={() => void refetch()} />;
  if (!d) return <Loading rows={12} />;
  const indicator = d.type === "ioc" || d.type === "phishing";
  const run = async (name: string, action: () => Promise<unknown>, done: string) => {
    setBusy(name);
    try { await action(); toast(done); await qc.invalidateQueries({ queryKey: key }); } catch (e) { toast(e as Error); }
    setBusy("");
  };
  const list = d.path.slice(0, d.path.lastIndexOf("/"));
  const back = { "/ransomware/groups": "/ransomware?tab=groups", "/vulnerabilities/advisories": "/vulnerabilities?tab=advisories", "/malware": "/threat-actors?tab=malware" }[list] ?? list;
  const external = safeUrl(d.source_url);
  const refs = rows(d.references).length || strings(d.references).length ? (d.references as (string | Row)[]) : [];
  const enrichment = rows(d.enrichment);
  return (
    <>
      <Link href={back} className="mb-2 inline-flex items-center gap-1 text-[13px] text-soft hover:text-cyan"><ArrowLeft className="size-4" aria-hidden />{MODULES[module]?.title}</Link>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <h1 className="min-w-0 text-xl font-semibold break-all">{indicator ? defang(d.title) : d.title}</h1>
        <div className="flex flex-wrap gap-2">
          {indicator && <Button onClick={() => navigator.clipboard.writeText(d.title).then(() => toast("Original value copied"), () => toast("Copying is blocked by the browser", true))}><Copy className="size-4" aria-hidden />Copy original value</Button>}
          {d.type === "news" && can("ai.use") && <Button busy={busy === "sum"} onClick={() => void run("sum", () => api("POST", `/intel/news/${d.id}/summarize`), "Summary requested. It appears here when it is ready.")}><Bot className="size-4" aria-hidden />Summarize with AI</Button>}
          {can("correlation.run") && <Button busy={busy === "assess"} onClick={() => void run("assess", () => api("POST", "/correlation/assess", { type: d.type, id: d.id }), "Assessment saved")}><Bot className="size-4" aria-hidden />AI assessment</Button>}
          {external && <a href={external} target="_blank" rel="noopener noreferrer nofollow" className={buttonClass()}><ExternalLink className="size-4" aria-hidden />Original source</a>}
        </div>
      </div>
      <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="min-w-0 space-y-3">
          {str(d.description || d.summary) && <Panel title="Description"><p className="text-[13.5px] break-words whitespace-pre-wrap text-[#d5e6f2]">{str(d.description || d.summary)}</p></Panel>}
          {d.assessments.map((a) => <Panel key={a.id} title="AI assessment" action={<span className="text-xs text-dim">{a.model}, {dateTime(a.created_at)}</span>}><p className="text-[13.5px] whitespace-pre-wrap">{a.content}</p>{a.validation.unsupported_identifiers.length > 0 && <p className="mt-2 text-xs text-medium">Not found in the evidence: {a.validation.unsupported_identifiers.join(", ")}</p>}<details className="mt-2 text-[13px] text-soft"><summary className="cursor-pointer">Evidence ({a.evidence.length})</summary><EvidenceList items={a.evidence} scope={`a${a.id}`} /></details></Panel>)}
          {d.type === "vulnerability" && <VulnerabilityExtra d={d} />}
          {d.type === "advisory" && <Panel title="Affected packages">{rows(d.packages).length ? <DataTable rows={rows(d.packages)} rowKey={(r) => JSON.stringify(r)} columns={[{ key: "e", head: "Ecosystem", cell: (r) => str(r.ecosystem) }, { key: "n", head: "Package", cell: (r) => str(r.name) }, { key: "v", head: "Vulnerable versions", cell: (r) => str(r.vulnerable ?? r.vulnerable_range) || "—" }, { key: "p", head: "Patched version", cell: (r) => str(r.patched) || "None published" }]} /> : <Empty title="No packages listed" />}</Panel>}
          {d.type === "actor" && <ActorExtra d={d} />}
          <Panel title="Relationship graph"><Graph type={d.type} id={d.id} /></Panel>
          <Panel title={`Relationships (${d.relationships.length})`}><Relations items={d.relationships} /></Panel>
          <Techniques value={d.techniques ?? d.ttps} />
        </div>
        <div className="min-w-0 space-y-3">
          <Panel title="Details"><KV items={facts(d)} /></Panel>
          <Panel title="Sources">
            {!d.source_records.length && <p className="text-[13px] text-soft">The raw source record passed its retention period.</p>}
            <ul className="space-y-3 text-[13px]">
              {d.source_records.map((r) => (
                <li key={r.source + r.external_id} className="border-b border-line/60 pb-3 last:border-0 last:pb-0">
                  <p className="font-medium">{r.source_name}</p>
                  <p className="text-xs break-all text-dim">ID {indicator ? defang(r.external_id) : r.external_id}</p>
                  <p className="text-xs text-dim">First collected {dateTime(r.first_seen)}, last {dateTime(r.last_seen)}</p>
                  {safeUrl(r.url) && !(indicator && r.url === d.title) && <p className="text-xs"><ExtLink href={safeUrl(r.url)}>{r.url}</ExtLink></p>}
                  <details className="mt-1 text-xs"><summary className="cursor-pointer text-soft">Original record</summary><pre className="mt-1 max-h-64 overflow-auto rounded bg-bg p-2 text-[11px]">{JSON.stringify(r.payload, null, 2)}</pre></details>
                </li>
              ))}
            </ul>
          </Panel>
          {enrichment.length > 0 && <Panel title="Enrichment history"><ul className="space-y-2 text-xs">{enrichment.map((e, i) => <li key={i}><pre className="overflow-x-auto rounded bg-bg p-2">{JSON.stringify(e, null, 1)}</pre></li>)}</ul></Panel>}
          {refs.length > 0 && <Panel title={`References (${refs.length})`}><ul className="max-h-80 space-y-1.5 overflow-y-auto text-xs">{refs.map((r, i) => { const u = typeof r === "string" ? r : str(r.url); return <li key={i} className="break-all"><ExtLink href={safeUrl(u)}>{u || str((r as Row).source_name)}</ExtLink></li>; })}</ul></Panel>}
        </div>
      </div>
    </>
  );
}
