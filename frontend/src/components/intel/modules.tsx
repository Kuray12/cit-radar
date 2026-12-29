"use client";

import { t, tx } from "@/lib/i18n";
import type { ReactNode } from "react";
import { dec, ago, dateTime, day, defang, human, num, pct } from "@/lib/format";
import type { IntelItem } from "@/lib/types";
import { ScreenshotButton } from "./screenshot";
import { Badge, SeverityBadge, StatusBadge, TextLink, type Column } from "../ui";

type Item = IntelItem;
const s = (v: unknown) => (v === null || v === undefined ? "" : String(v));
const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);

const title = (head: string, extra?: (i: Item) => ReactNode, show: (v: string) => string = (v) => v, sort?: string): Column<Item> => ({
  key: "title", head, sort, className: "min-w-48 max-w-[460px]",
  cell: (i) => <><TextLink href={i.path} className="font-medium break-words">{show(i.title)}</TextLink>{extra && <div className="mt-0.5 line-clamp-2 text-xs text-dim">{extra(i)}</div>}</>,
});
const severity: Column<Item> = { key: "severity", head: t("Severity"), sort: "severity", cell: (i) => <SeverityBadge value={i.severity} /> };
const when = (key: string, head: string, sort = key): Column<Item> => ({ key, head, sort, className: "whitespace-nowrap", cell: (i) => <span title={dateTime(s(i[key]))}>{i[key] ? ago(s(i[key])) : "—"}</span> });
const text = (key: string, head: string, sort?: string, map: (v: string) => string = (v) => v): Column<Item> => ({ key, head, sort, cell: (i) => (s(i[key]) ? map(s(i[key])) : <span className="text-dim">—</span>) });
const status = (key: string, head: string): Column<Item> => ({ key, head, cell: (i) => (i[key] ? <StatusBadge value={s(i[key])} /> : "—") });
const linked = (i: Item, k: string) => num(((i.linked as Record<string, number> | undefined) ?? {})[k] ?? 0);

export interface Filter { key: string; label: string; options?: [string, string][]; input?: "text" | "number" }
export interface ModuleSpec {
  key: string; title: string; description: string; columns: Column<Item>[]; filters: Filter[]; sort: string; empty: string;
}
const yes: [string, string][] = [["true", t("Yes")], ["false", t("No")]];

/** Definition of each list page. Filters without options take their values from the collected data. */
export const MODULES: Record<string, ModuleSpec> = {
  vulnerabilities: {
    key: "vulnerabilities", title: t("Vulnerabilities"), sort: "published_at", empty: t("Enable NVD or CISA KEV in Intelligence Sources."),
    description: t("CVE records from NVD, combined with CISA KEV, FIRST EPSS and Exploit-DB references."),
    columns: [
      title("CVE", (i) => s(i.description), undefined, "cve_id"), severity,
      { key: "cvss", head: "CVSS", sort: "cvss_v3_score", right: true, cell: (i) => (i.cvss_score ? dec(Number(i.cvss_score)) : "—") },
      { key: "epss", head: "EPSS", sort: "epss_score", right: true, cell: (i) => pct(i.epss_score as number | null) },
      { key: "flags", head: t("Exploitation"), cell: (i) => <span className="flex flex-wrap gap-1">{Boolean(i.is_kev) && <Badge color="var(--color-critical)">KEV</Badge>}{Boolean(i.has_exploit) && <Badge color="var(--color-high)">{tx("Exploit reference")}</Badge>}{!i.is_kev && !i.has_exploit && <span className="text-dim">{tx("None recorded")}</span>}</span> },
      { key: "products", head: t("Products"), className: "max-w-52", cell: (i) => <span className="line-clamp-2 break-words text-soft">{(i.products as { vendor?: string; product?: string }[] | undefined)?.map((p) => [p.vendor, p.product].filter(Boolean).join(" ")).join(", ") || "—"}</span> },
      when("published_at", t("Published")), when("modified_at", t("Modified")),
    ],
    filters: [{ key: "severity", label: t("Severity") }, { key: "is_kev", label: t("In CISA KEV"), options: yes }, { key: "has_exploit", label: t("Exploit reference"), options: yes }, { key: "kev_ransomware", label: t("Used by ransomware"), options: [["true", t("Yes")]] }, { key: "min_epss", label: t("Minimum EPSS"), options: [["0.1", "10%"], ["0.5", "50%"], ["0.9", "90%"]] }, { key: "min_cvss", label: t("Minimum CVSS"), options: [["7", "7.0"], ["9", "9.0"]] }, { key: "product", label: t("Product"), input: "text" }],
  },
  advisories: {
    key: "advisories", title: t("GitHub Security Advisories"), sort: "published_at", empty: t("Enable GitHub Security Advisories in Intelligence Sources."), description: t("Reviewed advisories with affected packages and patched versions."),
    columns: [title("GHSA", (i) => s(i.summary)), severity, text("cve_id", "CVE"), { key: "eco", head: t("Ecosystems"), cell: (i) => list(i.ecosystems).join(", ") || "—" }, when("published_at", t("Published"))],
    filters: [{ key: "severity", label: t("Severity") }, { key: "ecosystems", label: t("Ecosystem") }],
  },
  ransomware: {
    key: "ransomware", title: t("Ransomware victims"), sort: "observed_at", empty: t("Enable ransomware.live in Intelligence Sources."), description: t("Claims from leak sites. A claim is an allegation until an independent source confirms it."),
    columns: [title(t("Victim"), (i) => s(i.description), undefined, "victim"), text("group_name", t("Group")), text("country_name", t("Country")), text("sector", t("Sector")), status("verification", t("Verification")), when("observed_at", t("Published"), "observed_at"),
      { key: "shot", head: t("Screenshot"), cell: (i) => (s(i.screenshot) ? <ScreenshotButton id={i.id} name={i.title} /> : <span className="text-dim">—</span>) }],
    filters: [{ key: "country", label: t("Country") }, { key: "sector", label: t("Sector") }, { key: "verification", label: t("Verification") }],
  },
  "ransomware-groups": {
    key: "ransomware-groups", title: t("Ransomware groups"), sort: "last_seen", empty: t("Enable ransomware.live in Intelligence Sources."), description: t("Groups with their claimed victims."),
    columns: [title(t("Group"), (i) => s(i.description), undefined, "name"), severity, { key: "victims", head: t("Claimed victims"), sort: "victim_count", right: true, cell: (i) => num(i.victim_count as number) }, when("first_seen", t("First seen"), "first_seen"), when("last_seen", t("Last seen"))],
    filters: [{ key: "severity", label: t("Severity") }],
  },
  phishing: {
    key: "phishing", title: t("Phishing"), sort: "first_seen", empty: t("Enable OpenPhish or CERT Polska in Intelligence Sources."), description: t("Reported phishing URLs and domains. Values are defanged on screen; exports contain the original value."),
    columns: [title(t("Indicator"), undefined, defang), text("brand", t("Impersonated brand")), text("indicator_type", t("Type"), undefined, human), severity, status("verification", t("Validation")), { key: "sources", head: t("Sources"), cell: (i) => list(i.sources).map(human).join(", ") }, when("first_seen", t("First seen")), when("last_seen", t("Last seen"))],
    filters: [{ key: "severity", label: t("Severity") }, { key: "brand", label: t("Brand") }, { key: "verification", label: t("Validation") }, { key: "indicator_type", label: t("Type") }, { key: "sources", label: t("Source") }],
  },
  incidents: {
    key: "incidents", title: t("Cyber attacks"), sort: "occurred_at", empty: t("Enable a cyber attack source in Intelligence Sources."), description: t("Verified incidents, reported incidents and unconfirmed claims, clearly separated."),
    columns: [title(t("Incident"), (i) => s(i.description)), text("kind", t("Type"), undefined, human), severity, status("verification", t("Verification")), text("country_name", t("Country")), text("sector", t("Sector")), when("occurred_at", t("Date"))],
    filters: [{ key: "kind", label: t("Type") }, { key: "severity", label: t("Severity") }, { key: "verification", label: t("Verification") }, { key: "country", label: t("Country") }, { key: "sector", label: t("Sector") }],
  },
  news: {
    key: "news", title: t("Cybersecurity news"), sort: "published_at", empty: t("Enable a news feed in Intelligence Sources."), description: t("Headlines and excerpts with links to the original articles. Duplicates are grouped."),
    columns: [title(t("Article"), (i) => s(i.summary)), text("category", t("Category"), undefined, human), text("source_key", t("Source"), undefined, human), when("published_at", t("Published"))],
    filters: [{ key: "category", label: t("Category") }, { key: "source_key", label: t("Source") }, { key: "duplicates", label: t("Duplicates"), options: [["true", t("Show")]] }],
  },
  iocs: {
    key: "iocs", title: t("IOC database"), sort: "last_seen", empty: t("Enable an IOC source in Intelligence Sources."), description: t("Indicators from all sources, merged by value. Values are defanged on screen; exports contain the original value."),
    columns: [title(t("Indicator"), undefined, defang, "value"), text("ioc_type", t("Type"), undefined, (v) => v.toUpperCase()), status("reputation", t("Reputation")), severity, { key: "confidence", head: t("Confidence"), cell: (i) => <StatusBadge value={i.confidence} /> }, text("malware", t("Malware")), { key: "sources", head: t("Sources"), cell: (i) => list(i.sources).map(human).join(", ") }, when("last_seen", t("Last seen"))],
    filters: [{ key: "ioc_type", label: t("Type") }, { key: "severity", label: t("Severity") }, { key: "reputation", label: t("Reputation") }, { key: "malware", label: t("Malware") }, { key: "country", label: t("Country") }, { key: "sources", label: t("Source") }],
  },
  actors: {
    key: "actors", title: t("Threat actors"), sort: "activity_score", empty: t("Enable MITRE ATT&CK or the MISP Galaxy in Intelligence Sources."), description: t("Actor profiles from MITRE ATT&CK and the MISP Galaxy, and ransomware groups. The score is a CIT RADAR score, not an external rating."),
    columns: [title(t("Actor"), (i) => list(i.aliases).slice(0, 6).join(", "), undefined, "name"), text("kind", t("Kind"), undefined, human), { key: "score", head: t("CIT RADAR score"), sort: "activity_score", right: true, cell: (i) => Number(i.activity_score).toFixed(0) }, { key: "attr", head: t("Attribution"), cell: (i) => (i.attribution ? <span>{s(i.attribution)} <StatusBadge value={s(i.attribution_confidence)} label={t("{0} confidence", human(s(i.attribution_confidence)))} /></span> : <span className="text-dim">{tx("Not stated")}</span>) }, { key: "campaigns", head: t("Campaigns"), right: true, cell: (i) => linked(i, "campaign") }, { key: "malware", head: t("Malware"), right: true, cell: (i) => linked(i, "malware") }, when("last_seen", t("Last activity"))],
    filters: [{ key: "kind", label: t("Kind") }, { key: "attribution", label: t("Attribution") }, { key: "target_sectors", label: t("Target sector") }, { key: "target_countries", label: t("Target country") }],
  },
  malware: {
    key: "malware", title: t("Malware"), sort: "name", empty: t("Enable MITRE ATT&CK in Intelligence Sources."), description: t("Malware families and tools."),
    columns: [title(t("Name"), (i) => s(i.description), undefined, "name"), text("kind", t("Kind"), undefined, human), { key: "actors", head: t("Actors"), right: true, cell: (i) => linked(i, "actor") }, { key: "iocs", head: t("IOCs"), right: true, cell: (i) => linked(i, "ioc") }], filters: [{ key: "kind", label: t("Kind") }],
  },
  campaigns: {
    key: "campaigns", title: t("Campaign monitoring"), sort: "last_seen", empty: t("Enable MITRE ATT&CK or a MISP feed in Intelligence Sources."), description: t("Campaigns published by MITRE ATT&CK and MISP feeds, with linked actors, malware, CVEs and IOCs."),
    columns: [title(t("Campaign"), (i) => s(i.description), undefined, "name"), severity, { key: "actors", head: t("Actors"), right: true, cell: (i) => linked(i, "actor") }, { key: "malware", head: t("Malware"), right: true, cell: (i) => linked(i, "malware") }, { key: "cves", head: t("CVEs"), right: true, cell: (i) => linked(i, "vulnerability") }, { key: "iocs", head: t("IOCs"), right: true, cell: (i) => linked(i, "ioc") }, { ...when("first_seen", t("First seen")), cell: (i) => day(s(i.first_seen)) }, { ...when("last_seen", t("Last seen")), cell: (i) => day(s(i.last_seen)) }],
    filters: [{ key: "severity", label: t("Severity") }],
  },
};
