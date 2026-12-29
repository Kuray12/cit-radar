"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Bot, Copy, ExternalLink } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { api, get } from "@/lib/api";
import { dec, dateTime, day, defang, human, num, pct, safeUrl } from "@/lib/format";
import type { IntelDetail, Relationship } from "@/lib/types";
import { EvidenceList } from "../assistant/message";
import { useToast } from "../providers";
import { AffectedAssets } from "../assets/alert-parts";
import { ScreenshotPanel } from "./screenshot";
import { useMe } from "../shell/me";
import { Badge, Button, buttonClass, DataTable, Empty, ErrorNote, ExtLink, KV, Loading, Panel, SeverityBadge, StatusBadge, TextLink } from "../ui";
import { EvidenceItems, Graph } from "./graph";
import { Actions, Overview, References, Related, Sections } from "./guide";
import { MODULES } from "./modules";

type Row = Record<string, unknown>;
const rows = (v: unknown): Row[] => (Array.isArray(v) ? (v as Row[]) : []);
const str = (v: unknown) => (v === null || v === undefined ? "" : String(v));
const strings = (v: unknown) => (Array.isArray(v) ? v.map(String) : []);
const chips = (v: unknown) => { const x = strings(v); return x.length ? <span className="flex flex-wrap gap-1">{x.slice(0, 60).map((c) => <Badge key={c}>{c}</Badge>)}</span> : null; };
const when = (v: unknown) => (v ? dateTime(str(v)) : null);

/** Facts shown for each record type; empty values are left out. */
function facts(d: IntelDetail): [string, React.ReactNode][] {
  const common: [string, React.ReactNode][] = [[t("Severity"), <SeverityBadge key="s" value={d.severity} />], [t("Confidence"), <StatusBadge key="c" value={d.confidence} />], [t("First seen"), when(d.first_seen)], [t("Last seen"), when(d.last_seen)]];
  const verified: [string, React.ReactNode] = [t("Verification"), d.verification ? <StatusBadge key="v" value={str(d.verification)} /> : null];
  switch (d.type) {
    case "vulnerability": return [
      [t("Severity"), <SeverityBadge key="s" value={d.severity} />], ["CVSS v3", d.cvss_v3_score ? `${str(d.cvss_v3_score)} ${str(d.cvss_v3_vector)}` : null], ["CVSS v4", d.cvss_v4_score ? `${str(d.cvss_v4_score)} ${str(d.cvss_v4_vector)}` : null],
      ["EPSS", d.epss_score !== null ? t("{0} (percentile {1})", pct(d.epss_score as number, 2), pct(d.epss_percentile as number)) : t("Not scored")], ["CISA KEV", d.is_kev ? <Badge key="k" color="var(--color-critical)">{tx("Known exploited")}</Badge> : t("Not listed")],
      [t("Exploit reference"), d.has_exploit ? t("Recorded, see below") : t("None recorded")], ["CWE", chips(d.cwes)], [t("Published"), when(d.published_at)], [t("Modified"), when(d.modified_at)], [t("Status"), human(str(d.status))]];
    case "advisory": return [...common, ["CVE", d.cve_id ? <TextLink key="c" href={`/vulnerabilities/${str(d.cve_id)}`}>{str(d.cve_id)}</TextLink> : null], ["CVSS", str(d.cvss_score)], [t("Ecosystems"), chips(d.ecosystems)], [t("Published"), when(d.published_at)], [t("Withdrawn"), when(d.withdrawn_at)]];
    case "victim": return [...common, verified, [t("Group"), <TextLink key="g" href={`/ransomware/groups/${str(d.group_id)}`}>{str(d.group_name)}</TextLink>], [t("Country"), str(d.country_name)], [t("Sector"), str(d.sector)], [t("Website"), d.website ? defang(str(d.website)) : null], [t("Published"), when(d.observed_at)]];
    case "phishing": return [...common, verified, [t("Type"), human(str(d.indicator_type))], [t("Domain"), d.domain ? defang(str(d.domain)) : null], [t("Impersonated brand"), str(d.brand)], [t("Status"), human(str(d.status))], [t("Hosting IP"), str(d.hosting_ip)], [t("Hosting country"), str(d.hosting_country)], [t("Sources"), chips(d.sources)]];
    case "incident": return [...common, verified, [t("Type"), human(str(d.kind))], [t("Date"), when(d.occurred_at)], [t("Country"), str(d.country_name)], [t("Sector"), str(d.sector)], [t("Organization"), str(d.victim)], [t("Domain"), d.domain ? defang(str(d.domain)) : null], [t("Records affected"), d.records_affected ? num(d.records_affected as number) : null], [t("Data"), chips(d.data_classes)]];
    case "ioc": return [...common, [t("Type"), str(d.ioc_type).toUpperCase()], [t("Reputation"), <StatusBadge key="r" value={str(d.reputation)} />], [t("Malware"), str(d.malware)], [t("Threat"), str(d.threat_label)], [t("Country"), d.country_name ? `${str(d.country_name)} (${d.location_kind === "source_ip" ? t("IP geolocation, not proof of the attacker's location") : human(str(d.location_kind)).toLowerCase()})` : null], [t("Network"), str(d.asn)], [t("Tags"), chips(d.tags)], [t("Sources"), chips(d.sources)]];
    case "actor": return [["MITRE ID", str(d.mitre_id)], [t("Kind"), human(str(d.kind))], [t("Aliases"), chips(d.aliases)], [t("Attribution"), d.attribution ? <span key="a">{str(d.attribution)} <StatusBadge value={str(d.attribution_confidence)} label={t("{0} confidence", human(str(d.attribution_confidence)))} /> <span className="text-dim">{tx("as reported by the source, not established fact")}</span></span> : t("Not stated")], [t("Target sectors"), chips(d.target_sectors)], [t("Target countries"), chips(d.target_countries)], [t("First activity"), when(d.first_seen)], [t("Last activity"), when(d.last_seen)]];
    case "news": return [[t("Source"), human(d.source_key)], [t("Category"), human(str(d.category))], [t("Published"), when(d.published_at)], [t("Author"), str(d.author)], [t("AI summary"), d.ai_summary ? str(d.ai_summary) : null]];
    case "campaign": case "malware": case "ransomware_group": return [...common, ["MITRE ID", str(d.mitre_id)], [t("Kind"), d.kind ? human(str(d.kind)) : null], [t("Aliases"), chips(d.aliases)], [t("Claimed victims"), d.victim_count !== undefined ? num(d.victim_count as number) : null], [t("Target sectors"), chips(d.target_sectors)], [t("Target countries"), chips(d.target_countries)]];
    default: return common;
  }
}

function Relations({ items }: { items: Relationship[] }) {
  const [all, setAll] = useState(false);
  if (!items.length) return <p className="text-[13px] text-soft">{tx("No source links this record to another one yet. Relationships need evidence; similar words are not enough.")}</p>;
  return (
    <>
      <DataTable rows={all ? items : items.slice(0, 15)} rowKey={(r) => r.id} columns={[
        { key: "rel", head: t("Relationship"), cell: (r) => <span className="whitespace-nowrap">{r.direction === "out" ? human(r.rel_type) : t("{0} (incoming)", human(r.rel_type))}</span> },
        { key: "to", head: t("Record"), className: "min-w-40", cell: (r) => <><TextLink href={r.path} className="break-words">{["ioc", "phishing"].includes(r.type) ? defang(r.title) : r.title}</TextLink><div className="text-xs text-dim">{human(r.type)}</div></> },
        { key: "conf", head: t("Confidence"), cell: (r) => <StatusBadge value={r.confidence} /> },
        { key: "ev", head: t("Basis and evidence"), className: "min-w-64", cell: (r) => <><p>{ts(r.basis_label)}</p><EvidenceItems items={r.evidence} /></> },
      ]} />
      {items.length > 15 && !all && <Button className="mt-2" onClick={() => setAll(true)}>{tx("Show all {0}", items.length)}</Button>}
    </>
  );
}

function VulnerabilityExtra({ d }: { d: IntelDetail }) {
  const kev = d.kev as Row | null, exploits = rows(d.exploits), epss = rows(d.epss_history);
  return (
    <>
      {kev && <Panel title={t("CISA Known Exploited Vulnerabilities")}><KV items={[[t("Name"), str(kev.name)], [t("Added"), day(str(kev.date_added))], [t("Due date"), kev.due_date ? day(str(kev.due_date)) : null], [t("Used by ransomware"), kev.known_ransomware ? t("Known") : t("Not known")], [t("Required action"), str(kev.required_action)]]} /></Panel>}
      <Panel title={t("Affected products")}>
        {!rows(d.products).length ? <p className="text-[13px] text-soft">{tx("The source lists no products yet.")}</p> : (
          <div className="max-h-80 overflow-y-auto"><DataTable rows={rows(d.products)} rowKey={(r) => JSON.stringify(r)} columns={[{ key: "v", head: t("Vendor"), cell: (r) => human(str(r.vendor)) }, { key: "p", head: t("Product"), cell: (r) => human(str(r.product)) }, { key: "a", head: t("Affected versions"), cell: (r) => strings(r.affected).slice(0, 40).join("; ") + (strings(r.affected).length > 40 ? "; …" : "") || "—" }, { key: "f", head: t("Patched version"), cell: (r) => strings(r.fixed).join("; ") || "—" }]} /></div>
        )}
      </Panel>
      {exploits.length > 0 && <Panel title={t("Exploit references")}><p className="mb-2 text-xs text-dim">{tx("Listed in Exploit-DB. CIT RADAR stores the reference only, never the exploit code.")}</p><DataTable rows={exploits} rowKey={(r) => str(r.edb_id)} columns={[{ key: "id", head: "EDB", cell: (r) => <ExtLink href={safeUrl(r.url)}>{str(r.edb_id)}</ExtLink> }, { key: "t", head: t("Title"), cell: (r) => str(r.title) }, { key: "p", head: t("Platform"), cell: (r) => str(r.platform) }, { key: "v", head: t("Verified"), cell: (r) => (r.verified ? t("Yes") : t("No")) }, { key: "d", head: t("Published"), cell: (r) => day(str(r.published)) }]} /></Panel>}
      {epss.length > 1 && <Panel title={t("EPSS history")}><DataTable rows={[...epss].reverse()} rowKey={(r) => str(r.date)} columns={[{ key: "d", head: t("Date"), cell: (r) => day(str(r.date)) }, { key: "s", head: t("Score"), right: true, cell: (r) => pct(r.score as number, 2) }, { key: "p", head: t("Percentile"), right: true, cell: (r) => pct(r.percentile as number) }]} /></Panel>}
    </>
  );
}

function ActorExtra({ d }: { d: IntelDetail }) {
  const parts = d.score_components as Record<string, number>, weights = d.score_weights as Record<string, { weight: number; label: string }>;
  return (
    <Panel title={t("CIT RADAR score: {0}", dec(Number(d.activity_score)))}>
      <p className="mb-2 text-[13px] text-soft">{ts(str(d.score_formula))}</p>
      <DataTable rows={Object.entries(weights)} rowKey={([k]) => k} columns={[{ key: "l", head: t("Component"), cell: ([, w]) => ts(w.label) }, { key: "c", head: t("Count"), right: true, cell: ([k]) => num(parts[k] ?? 0) }, { key: "w", head: t("Weight"), right: true, cell: ([, w]) => w.weight }]} />
    </Panel>
  );
}

function Techniques({ value }: { value: unknown }) {
  const items = [...new Map(rows(value).map((t) => [str(t.id ?? t.technique_id) + str(t.name), t])).values()];
  if (!items.length) return null;
  return <Panel title={t("Techniques ({0})", items.length)}><div className="flex max-h-60 flex-wrap gap-1.5 overflow-y-auto">{items.map((t) => { const id = str(t.id ?? t.technique_id); return <a key={id + str(t.name)} href={`https://attack.mitre.org/techniques/${encodeURIComponent(id).replace(".", "/")}/`} target="_blank" rel="noopener noreferrer" className="rounded border border-line-2 px-2 py-0.5 text-xs hover:border-cyan" title={str(t.name)}>{id} {str(t.name)}</a>; })}</div></Panel>;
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
  const enrichment = rows(d.enrichment);
  return (
    <>
      <Link href={back} className="mb-2 inline-flex items-center gap-1 text-[13px] text-soft hover:text-cyan"><ArrowLeft className="size-4" aria-hidden />{MODULES[module]?.title}</Link>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <h1 className="min-w-0 text-xl font-semibold break-all">{indicator ? defang(d.title) : d.title}</h1>
        <div className="flex flex-wrap gap-2">
          {indicator && <Button onClick={() => navigator.clipboard.writeText(d.title).then(() => toast(t("Original value copied")), () => toast(t("Copying is blocked by the browser"), true))}><Copy className="size-4" aria-hidden />{tx("Copy original value")}</Button>}
          {d.type === "news" && can("ai.use") && <Button busy={busy === "sum"} onClick={() => void run("sum", () => api("POST", `/intel/news/${d.id}/summarize`), t("Summary requested. It appears here when it is ready."))}><Bot className="size-4" aria-hidden />{tx("Summarize with AI")}</Button>}
          {can("correlation.run") && <Button busy={busy === "assess"} onClick={() => void run("assess", () => api("POST", "/correlation/assess", { type: d.type, id: d.id }), t("Assessment saved"))}><Bot className="size-4" aria-hidden />{tx("AI assessment")}</Button>}
          {external && <a href={external} target="_blank" rel="noopener noreferrer nofollow" className={buttonClass()}><ExternalLink className="size-4" aria-hidden />{tx("Original source")}</a>}
        </div>
      </div>
      <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="min-w-0 space-y-3">
          <Overview guide={d.guide} source={d.source_records[0]?.source_name ?? human(d.source_key)} text={str(d.description || d.summary)} />
          {d.type === "victim" && str(d.screenshot) && <ScreenshotPanel id={d.id} name={d.title} />}
          {can("assets.read") && <AffectedAssets type={d.type} id={d.id} />}
          <Actions guide={d.guide} />
          <Sections guide={d.guide} />
          {d.assessments.map((a) => <Panel key={a.id} title={t("AI assessment")} action={<span className="text-xs text-dim">{a.model}, {dateTime(a.created_at)}</span>}><p className="text-[13.5px] whitespace-pre-wrap">{a.content}</p>{a.validation.unsupported_identifiers.length > 0 && <p className="mt-2 text-xs text-medium">{tx("Not found in the evidence: {0}", a.validation.unsupported_identifiers.join(", "))}</p>}<details className="mt-2 text-[13px] text-soft"><summary className="cursor-pointer">{tx("Evidence ({0})", a.evidence.length)}</summary><EvidenceList items={a.evidence} scope={`a${a.id}`} /></details></Panel>)}
          {d.type === "vulnerability" && <VulnerabilityExtra d={d} />}
          {d.type === "advisory" && <Panel title={t("Affected packages")}>{rows(d.packages).length ? <DataTable rows={rows(d.packages)} rowKey={(r) => JSON.stringify(r)} columns={[{ key: "e", head: t("Ecosystem"), cell: (r) => str(r.ecosystem) }, { key: "n", head: t("Package"), cell: (r) => str(r.name) }, { key: "v", head: t("Vulnerable versions"), cell: (r) => str(r.vulnerable ?? r.vulnerable_range) || "—" }, { key: "p", head: t("Patched version"), cell: (r) => str(r.patched) || t("None published") }]} /> : <Empty title={t("No packages listed")} />}</Panel>}
          {d.type === "actor" && <ActorExtra d={d} />}
          <Related guide={d.guide} show={(type, title) => (["ioc", "phishing"].includes(type) ? defang(title) : title)} />
          {d.relationships.length > 0 && <Panel title={t("Relationship graph")}><Graph type={d.type} id={d.id} /></Panel>}
          <Panel title={t("Relationships ({0})", d.relationships.length)}><Relations items={d.relationships} /></Panel>
          <Techniques value={d.techniques ?? d.ttps} />
        </div>
        <div className="min-w-0 space-y-3">
          <Panel title={t("Details")}><KV items={facts(d)} /></Panel>
          <References guide={d.guide} />
          <Panel title={t("Sources")}>
            {!d.source_records.length && <p className="text-[13px] text-soft">{tx("The raw source record passed its retention period.")}</p>}
            <ul className="space-y-3 text-[13px]">
              {d.source_records.map((r) => (
                <li key={r.source + r.external_id} className="border-b border-line/60 pb-3 last:border-0 last:pb-0">
                  <p className="font-medium">{r.source_name}</p>
                  <p className="text-xs break-all text-dim">ID {indicator ? defang(r.external_id) : r.external_id}</p>
                  <p className="text-xs text-dim">{tx("First collected {0}, last {1}", dateTime(r.first_seen), dateTime(r.last_seen))}</p>
                  {safeUrl(r.url) && !(indicator && r.url === d.title) && <p className="text-xs"><ExtLink href={safeUrl(r.url)}>{r.url}</ExtLink></p>}
                  <details className="mt-1 text-xs"><summary className="cursor-pointer text-soft">{tx("Original record")}</summary><pre className="mt-1 max-h-64 overflow-auto rounded bg-bg p-2 text-[11px]">{JSON.stringify(r.payload, null, 2)}</pre></details>
                </li>
              ))}
            </ul>
          </Panel>
          {enrichment.length > 0 && <Panel title={t("Enrichment history")}><ul className="space-y-2 text-xs">{enrichment.map((e, i) => <li key={i}><pre className="overflow-x-auto rounded bg-bg p-2">{JSON.stringify(e, null, 1)}</pre></li>)}</ul></Panel>}
        </div>
      </div>
    </>
  );
}
