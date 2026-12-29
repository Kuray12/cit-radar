"use client";

import type { ReactNode } from "react";
import { ago, dateTime, day, defang, human, num, pct } from "@/lib/format";
import type { IntelItem } from "@/lib/types";
import { Badge, SeverityBadge, StatusBadge, TextLink, type Column } from "../ui";

type Item = IntelItem;
const s = (v: unknown) => (v === null || v === undefined ? "" : String(v));
const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);

const title = (head: string, extra?: (i: Item) => ReactNode, show: (v: string) => string = (v) => v, sort?: string): Column<Item> => ({
  key: "title", head, sort, className: "min-w-48 max-w-[460px]",
  cell: (i) => <><TextLink href={i.path} className="font-medium break-words">{show(i.title)}</TextLink>{extra && <div className="mt-0.5 line-clamp-2 text-xs text-dim">{extra(i)}</div>}</>,
});
const severity: Column<Item> = { key: "severity", head: "Severity", sort: "severity", cell: (i) => <SeverityBadge value={i.severity} /> };
const when = (key: string, head: string, sort = key): Column<Item> => ({ key, head, sort, className: "whitespace-nowrap", cell: (i) => <span title={dateTime(s(i[key]))}>{i[key] ? ago(s(i[key])) : "—"}</span> });
const text = (key: string, head: string, sort?: string, map: (v: string) => string = (v) => v): Column<Item> => ({ key, head, sort, cell: (i) => (s(i[key]) ? map(s(i[key])) : <span className="text-dim">—</span>) });
const status = (key: string, head: string): Column<Item> => ({ key, head, cell: (i) => (i[key] ? <StatusBadge value={s(i[key])} /> : "—") });
const linked = (i: Item, k: string) => num(((i.linked as Record<string, number> | undefined) ?? {})[k] ?? 0);

export interface Filter { key: string; label: string; options?: [string, string][]; input?: "text" | "number" }
export interface ModuleSpec {
  key: string; title: string; description: string; columns: Column<Item>[]; filters: Filter[]; sort: string; empty: string;
}
const yes: [string, string][] = [["true", "Yes"], ["false", "No"]];

/** Definition of each list page. Filters without options take their values from the collected data. */
export const MODULES: Record<string, ModuleSpec> = {
  vulnerabilities: {
    key: "vulnerabilities", title: "Vulnerabilities", sort: "published_at", empty: "Enable NVD or CISA KEV in Intelligence Sources.",
    description: "CVE records from NVD, combined with CISA KEV, FIRST EPSS and Exploit-DB references.",
    columns: [
      title("CVE", (i) => s(i.description), undefined, "cve_id"), severity,
      { key: "cvss", head: "CVSS", sort: "cvss_v3_score", right: true, cell: (i) => (i.cvss_score ? Number(i.cvss_score).toFixed(1) : "—") },
      { key: "epss", head: "EPSS", sort: "epss_score", right: true, cell: (i) => pct(i.epss_score as number | null) },
      { key: "flags", head: "Exploitation", cell: (i) => <span className="flex flex-wrap gap-1">{Boolean(i.is_kev) && <Badge color="var(--color-critical)">KEV</Badge>}{Boolean(i.has_exploit) && <Badge color="var(--color-high)">Exploit reference</Badge>}{!i.is_kev && !i.has_exploit && <span className="text-dim">None recorded</span>}</span> },
      { key: "products", head: "Products", className: "max-w-52", cell: (i) => <span className="line-clamp-2 break-words text-soft">{(i.products as { vendor?: string; product?: string }[] | undefined)?.map((p) => [p.vendor, p.product].filter(Boolean).join(" ")).join(", ") || "—"}</span> },
      when("published_at", "Published"), when("modified_at", "Modified"),
    ],
    filters: [{ key: "severity", label: "Severity" }, { key: "is_kev", label: "In CISA KEV", options: yes }, { key: "has_exploit", label: "Exploit reference", options: yes }, { key: "kev_ransomware", label: "Used by ransomware", options: [["true", "Yes"]] }, { key: "min_epss", label: "Minimum EPSS", options: [["0.1", "10%"], ["0.5", "50%"], ["0.9", "90%"]] }, { key: "min_cvss", label: "Minimum CVSS", options: [["7", "7.0"], ["9", "9.0"]] }, { key: "product", label: "Product", input: "text" }],
  },
  advisories: {
    key: "advisories", title: "GitHub Security Advisories", sort: "published_at", empty: "Enable GitHub Security Advisories in Intelligence Sources.", description: "Reviewed advisories with affected packages and patched versions.",
    columns: [title("GHSA", (i) => s(i.summary)), severity, text("cve_id", "CVE"), { key: "eco", head: "Ecosystems", cell: (i) => list(i.ecosystems).join(", ") || "—" }, when("published_at", "Published")],
    filters: [{ key: "severity", label: "Severity" }, { key: "ecosystems", label: "Ecosystem" }],
  },
  ransomware: {
    key: "ransomware", title: "Ransomware victims", sort: "observed_at", empty: "Enable ransomware.live in Intelligence Sources.", description: "Claims from leak sites. A claim is an allegation until an independent source confirms it.",
    columns: [title("Victim", (i) => s(i.description), undefined, "victim"), text("group_name", "Group"), text("country_name", "Country"), text("sector", "Sector"), status("verification", "Verification"), when("observed_at", "Published", "observed_at")],
    filters: [{ key: "country", label: "Country" }, { key: "sector", label: "Sector" }, { key: "verification", label: "Verification" }],
  },
  "ransomware-groups": {
    key: "ransomware-groups", title: "Ransomware groups", sort: "last_seen", empty: "Enable ransomware.live in Intelligence Sources.", description: "Groups with their claimed victims.",
    columns: [title("Group", (i) => s(i.description), undefined, "name"), severity, { key: "victims", head: "Claimed victims", sort: "victim_count", right: true, cell: (i) => num(i.victim_count as number) }, when("first_seen", "First seen", "first_seen"), when("last_seen", "Last seen")],
    filters: [{ key: "severity", label: "Severity" }],
  },
  phishing: {
    key: "phishing", title: "Phishing", sort: "first_seen", empty: "Enable OpenPhish or CERT Polska in Intelligence Sources.", description: "Reported phishing URLs and domains. Values are defanged on screen; exports contain the original value.",
    columns: [title("Indicator", undefined, defang), text("brand", "Impersonated brand"), text("indicator_type", "Type", undefined, human), severity, status("verification", "Validation"), { key: "sources", head: "Sources", cell: (i) => list(i.sources).map(human).join(", ") }, when("first_seen", "First seen"), when("last_seen", "Last seen")],
    filters: [{ key: "severity", label: "Severity" }, { key: "brand", label: "Brand" }, { key: "verification", label: "Validation" }, { key: "indicator_type", label: "Type" }, { key: "sources", label: "Source" }],
  },
  incidents: {
    key: "incidents", title: "Cyber attacks", sort: "occurred_at", empty: "Enable a cyber attack source in Intelligence Sources.", description: "Verified incidents, reported incidents and unconfirmed claims, clearly separated.",
    columns: [title("Incident", (i) => s(i.description)), text("kind", "Type", undefined, human), severity, status("verification", "Verification"), text("country_name", "Country"), text("sector", "Sector"), when("occurred_at", "Date")],
    filters: [{ key: "kind", label: "Type" }, { key: "severity", label: "Severity" }, { key: "verification", label: "Verification" }, { key: "country", label: "Country" }, { key: "sector", label: "Sector" }],
  },
  news: {
    key: "news", title: "Cybersecurity news", sort: "published_at", empty: "Enable a news feed in Intelligence Sources.", description: "Headlines and excerpts with links to the original articles. Duplicates are grouped.",
    columns: [title("Article", (i) => s(i.summary)), text("category", "Category", undefined, human), text("source_key", "Source", undefined, human), when("published_at", "Published")],
    filters: [{ key: "category", label: "Category" }, { key: "source_key", label: "Source" }, { key: "duplicates", label: "Duplicates", options: [["true", "Show"]] }],
  },
  iocs: {
    key: "iocs", title: "IOC database", sort: "last_seen", empty: "Enable an IOC source in Intelligence Sources.", description: "Indicators from all sources, merged by value. Values are defanged on screen; exports contain the original value.",
    columns: [title("Indicator", undefined, defang, "value"), text("ioc_type", "Type", undefined, (v) => v.toUpperCase()), status("reputation", "Reputation"), severity, { key: "confidence", head: "Confidence", cell: (i) => <StatusBadge value={i.confidence} /> }, text("malware", "Malware"), { key: "sources", head: "Sources", cell: (i) => list(i.sources).map(human).join(", ") }, when("last_seen", "Last seen")],
    filters: [{ key: "ioc_type", label: "Type" }, { key: "severity", label: "Severity" }, { key: "reputation", label: "Reputation" }, { key: "malware", label: "Malware" }, { key: "country", label: "Country" }, { key: "sources", label: "Source" }],
  },
  actors: {
    key: "actors", title: "Threat actors", sort: "activity_score", empty: "Enable MITRE ATT&CK or the MISP Galaxy in Intelligence Sources.", description: "Actor profiles from MITRE ATT&CK and the MISP Galaxy, and ransomware groups. The score is a CIT RADAR score, not an external rating.",
    columns: [title("Actor", (i) => list(i.aliases).slice(0, 6).join(", "), undefined, "name"), text("kind", "Kind", undefined, human), { key: "score", head: "CIT RADAR score", sort: "activity_score", right: true, cell: (i) => Number(i.activity_score).toFixed(0) }, { key: "attr", head: "Attribution", cell: (i) => (i.attribution ? <span>{s(i.attribution)} <StatusBadge value={s(i.attribution_confidence)} label={`${human(s(i.attribution_confidence))} confidence`} /></span> : <span className="text-dim">Not stated</span>) }, { key: "campaigns", head: "Campaigns", right: true, cell: (i) => linked(i, "campaign") }, { key: "malware", head: "Malware", right: true, cell: (i) => linked(i, "malware") }, when("last_seen", "Last activity")],
    filters: [{ key: "kind", label: "Kind" }, { key: "attribution", label: "Attribution" }, { key: "target_sectors", label: "Target sector" }, { key: "target_countries", label: "Target country" }],
  },
  malware: {
    key: "malware", title: "Malware", sort: "name", empty: "Enable MITRE ATT&CK in Intelligence Sources.", description: "Malware families and tools.",
    columns: [title("Name", (i) => s(i.description), undefined, "name"), text("kind", "Kind", undefined, human), { key: "actors", head: "Actors", right: true, cell: (i) => linked(i, "actor") }, { key: "iocs", head: "IOCs", right: true, cell: (i) => linked(i, "ioc") }], filters: [{ key: "kind", label: "Kind" }],
  },
  campaigns: {
    key: "campaigns", title: "Campaign monitoring", sort: "last_seen", empty: "Enable MITRE ATT&CK or a MISP feed in Intelligence Sources.", description: "Campaigns published by MITRE ATT&CK and MISP feeds, with linked actors, malware, CVEs and IOCs.",
    columns: [title("Campaign", (i) => s(i.description), undefined, "name"), severity, { key: "actors", head: "Actors", right: true, cell: (i) => linked(i, "actor") }, { key: "malware", head: "Malware", right: true, cell: (i) => linked(i, "malware") }, { key: "cves", head: "CVEs", right: true, cell: (i) => linked(i, "vulnerability") }, { key: "iocs", head: "IOCs", right: true, cell: (i) => linked(i, "ioc") }, { ...when("first_seen", "First seen"), cell: (i) => day(s(i.first_seen)) }, { ...when("last_seen", "Last seen"), cell: (i) => day(s(i.last_seen)) }],
    filters: [{ key: "severity", label: "Severity" }],
  },
};
