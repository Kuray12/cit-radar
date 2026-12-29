"use client";

import { ExternalLink, KeyRound } from "lucide-react";
import Link from "next/link";
import { useState, type ReactNode } from "react";
import { useMe } from "@/components/shell/me";
import { Badge, buttonClass, PageHeader, Tabs } from "@/components/ui";
import { CopyButton } from "@/components/ui/copy";
import { t, tx } from "@/lib/i18n";
import EXAMPLES from "./examples.json";

type Lang = "curl" | "python" | "powershell";
interface Example { id: string; method: string; path: string; permission: string; body?: object }
const LANGS = [["curl", "cURL"], ["python", "Python"], ["powershell", "PowerShell"]] as const;
const TITLES: Record<string, string> = {
  ioc: t("Look up an indicator"), kev: t("Exploited CVEs of the last 30 days"), ransomware: t("Ransomware claims in one country"), search: t("Search all intelligence"),
  alerts: t("Overdue asset alerts"), customers: t("Customers with their risk score"), update: t("Resolve an asset alert"), report: t("Generate a report"),
};
const NOTES: Record<string, string> = {
  ioc: t("q finds partial matches, so compare the value field with your indicator. An empty list means the indicator is not known here, not that it is safe."),
  ransomware: t("Claims come from leak sites and are not verified."),
  update: t("Take the ids from the alert list."),
  report: t("The answer contains the id. Ask GET /reports/ID until status is completed, then download GET /reports/ID/files/pdf. Both need permission to read reports."),
};
const MODULES: [string, string, string][] = [
  ["iocs", t("Indicators of compromise"), "ioc_type, malware, country, reputation, sources, tags"], ["vulnerabilities", t("Vulnerabilities"), "is_kev, has_exploit, min_cvss, min_epss, product"],
  ["advisories", t("GitHub advisories"), "ecosystems"], ["ransomware", t("Ransomware victims"), "country, sector, group_id"], ["ransomware-groups", t("Ransomware groups"), ""],
  ["phishing", t("Phishing indicators"), "brand, status, indicator_type"], ["incidents", t("Cyber attacks"), "kind, country, sector"], ["actors", t("Threat actors"), "target_sectors, target_countries"],
  ["campaigns", t("Campaigns"), ""], ["malware", t("Malware"), "kind"], ["news", t("News"), "category"],
];

/** The same request in each language. The key comes from an environment variable, so it stays out of scripts. */
function code(lang: Lang, base: string, { method, path, body }: Omit<Example, "id" | "permission">): string {
  const url = `${base}${path}`, json = body && JSON.stringify(body);
  if (lang === "curl") return `curl ${json ? `-X ${method} ` : ""}"${url}" \\\n  -H "X-API-Key: $CITRADAR_KEY"${json ? ` \\\n  -H "Content-Type: application/json" \\\n  -d '${json}'` : ""}`;
  if (lang === "python") return `import os, requests\n\nr = requests.${method.toLowerCase()}(\n    "${url}",\n    headers={"X-API-Key": os.environ["CITRADAR_KEY"]},${json ? `\n    json=${json},` : ""}\n    timeout=30,\n)\nr.raise_for_status()\nprint(r.json())`;
  return `${json ? `$body = '${json}'\n` : ""}Invoke-RestMethod ${json ? `-Method ${method} ` : ""}"${url}" \`\n  -Headers @{ "X-API-Key" = $env:CITRADAR_KEY }${json ? ` \`\n  -ContentType "application/json" -Body $body` : ""}`;
}
const SAVE: Record<Lang, string> = { curl: `export CITRADAR_KEY="crk_..."`, python: `export CITRADAR_KEY="crk_..."`, powershell: `$env:CITRADAR_KEY = "crk_..."` };
const RESPONSE = `{
  "total": 1,
  "page": 1,
  "size": 25,
  "items": [
    {
      "id": 105,
      "value": "185.220.101.1",
      "ioc_type": "ipv4",
      "reputation": "suspicious",
      "severity": "low",
      "confidence": "medium",
      "first_seen": "2026-12-28T14:42:01+00:00",
      "source_key": "sans_isc",
      "source_url": "https://isc.sans.edu/ipinfo/185.220.101.1"
    }
  ]
}`;
const sync = (base: string) => `import csv, os, requests
from datetime import datetime, timedelta, timezone

since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
http = requests.Session()
http.headers["X-API-Key"] = os.environ["CITRADAR_KEY"]

with open("iocs.csv", "w", newline="", encoding="utf-8") as f:
    out = csv.writer(f)
    out.writerow(["value", "type", "severity", "malware", "source"])
    page = 1
    while True:
        r = http.get("${base}/intel/iocs", timeout=30,
                     params={"since": since, "size": 100, "page": page})
        r.raise_for_status()
        items = r.json()["items"]
        out.writerows([i["value"], i["ioc_type"], i["severity"], i["malware"], i["source_key"]] for i in items)
        if len(items) < 100:
            break
        page += 1`;

function Code({ text, title }: { text: string; title?: string }) {
  return (
    <div className="min-w-0 overflow-hidden rounded border border-line bg-panel-2">
      <div className="flex min-h-9 items-center justify-between gap-3 border-b border-line px-3"><span className="min-w-0 truncate font-mono text-xs text-dim">{title}</span><CopyButton text={text} className="text-soft" /></div>
      <pre tabIndex={0} aria-label={title ?? t("Code")} className="overflow-x-auto p-3 font-mono text-xs leading-5 text-ink">{text}</pre>
    </div>
  );
}
function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return <section id={id} className="scroll-mt-20 space-y-3 border-t border-line pt-6 first:border-0 first:pt-0"><h2 className="text-lg font-semibold">{title}</h2>{children}</section>;
}
const Text = ({ children }: { children: ReactNode }) => <p className="max-w-3xl text-sm leading-6 text-soft">{children}</p>;
function Rows({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  return <div className="overflow-x-auto rounded border border-line"><table className="w-full text-left text-[13px]"><thead className="text-dim"><tr>{head.map((h) => <th key={h} scope="col" className="px-3 py-2 font-medium">{h}</th>)}</tr></thead>
    <tbody>{rows.map((r, i) => <tr key={i} className="border-t border-line align-top">{r.map((c, k) => <td key={k} className="px-3 py-2">{c}</td>)}</tr>)}</tbody></table></div>;
}
const Mono = ({ children }: { children: ReactNode }) => <code className="font-mono text-xs text-cyan">{children}</code>;

const TOC = [["key", t("1. Get a key")], ["first", t("2. First request")], ["answer", t("3. Read the answer")], ["examples", t("4. Common tasks")], ["filters", t("5. Data and filters")], ["sync", t("6. Pull new indicators")], ["errors", t("7. Limits and errors")]] as const;

export default function Page() {
  const { can } = useMe();
  const [lang, setLang] = useState<Lang>("curl");
  const base = `${typeof location === "undefined" ? "" : location.origin}/api/v1`;
  const manage = can("settings.manage");
  const tabs = <Tabs tabs={LANGS} value={lang} onChange={setLang} label={t("Programming language")} />;
  return (
    <>
      <PageHeader title={t("API quickstart")} description={t("Connect a SIEM, SOAR or script to CIT RADAR in a few minutes.")}
        actions={<>{manage && <Link href="/integration/api-keys" className={buttonClass({ variant: "primary" })}><KeyRound className="size-4" aria-hidden />{tx("API Keys")}</Link>}<a href="/api/docs" target="_blank" rel="noreferrer" className={buttonClass({ variant: "outline" })}><ExternalLink className="size-4" aria-hidden />{tx("All endpoints")}</a></>} />
      <div className="grid gap-6 lg:grid-cols-[13rem_minmax(0,1fr)]">
        <nav aria-label={t("On this page")} className="hidden lg:block"><ol className="sticky top-20 space-y-1 border-l border-line text-[13px]">{TOC.map(([id, l]) => <li key={id}><a href={`#${id}`} className="-ml-px block border-l border-transparent py-1 pl-3 text-soft hover:border-cyan hover:text-ink">{l}</a></li>)}</ol></nav>
        <div className="panel min-w-0 space-y-8 p-4 sm:p-6">
          <Section id="key" title={TOC[0][1]}>
            <Text>{manage ? tx("Create a key in API Keys and choose only the permissions the tool needs. The key is shown once.") : tx("Ask an administrator for an API key. They create it in API Keys.")}</Text>
            <Text>{tx("Store the key in an environment variable instead of in the script:")}</Text>
            {tabs}<Code text={SAVE[lang]} title={lang === "powershell" ? "PowerShell" : "Shell"} />
          </Section>
          <Section id="first" title={TOC[1][1]}>
            <Text>{tx("Send the key in the X-API-Key header. Authorization: Bearer works too.")}</Text>
            {tabs}<Code text={code(lang, base, { method: "GET", path: "/intel/iocs?size=5" })} title="GET /intel/iocs" />
            <Text>{tx("The base address is")} <Mono>{base}</Mono></Text>
          </Section>
          <Section id="answer" title={TOC[2][1]}>
            <Text>{tx("Lists contain total, page, size and items. Every record names its source in source_key and source_url. Times are in UTC. This sample is shortened:")}</Text>
            <Code text={RESPONSE} title="JSON" />
          </Section>
          <Section id="examples" title={TOC[3][1]}>
            {tabs}
            <div className="space-y-6">{(EXAMPLES as Example[]).map((e) => (
              <article key={e.id} className="space-y-2"><h3 className="flex flex-wrap items-center gap-2 text-sm font-medium">{TITLES[e.id]}<Badge color="var(--color-blue)">{e.permission}</Badge></h3>
                <Code text={code(lang, base, e)} title={`${e.method} ${e.path.split("?")[0]}`} />{NOTES[e.id] && <p className="max-w-3xl text-[13px] text-dim">{NOTES[e.id]}</p>}</article>))}</div>
          </Section>
          <Section id="filters" title={TOC[4][1]}>
            <Text>{tx("Every data set is a list at /intel/NAME and one record at /intel/NAME/ID. CSV files are at /intel/NAME/export.csv and need the export permission.")}</Text>
            <Rows head={[t("Name"), t("Content"), t("Own filters")]} rows={MODULES.map(([k, l, f]) => [<Mono key="k">{k}</Mono>, l, f ? <span key="f" className="font-mono text-xs text-soft">{f}</span> : "—"])} />
            <Text>{tx("These filters work on every data set:")}</Text>
            <Rows head={[t("Filter"), t("Meaning")]} rows={[[<Mono key="a">q</Mono>, t("Text search")], [<Mono key="b">severity, confidence</Mono>, t("For example high. Repeat the filter for several values.")], [<Mono key="c">days</Mono>, t("Only records of the last days")], [<Mono key="d">since, until</Mono>, t("Period as an ISO 8601 date and time")], [<Mono key="e">page, size</Mono>, t("Page and records per page, at most 100")], [<Mono key="f">sort, dir</Mono>, t("Sort column, and asc or desc")]]} />
          </Section>
          <Section id="sync" title={TOC[5][1]}>
            <Text>{tx("This Python script saves the indicators of the last 24 hours as CSV, for a SIEM list or a firewall. Run it once a day. Check the list before you block with it.")}</Text>
            <Code text={sync(base)} title="sync_iocs.py" />
          </Section>
          <Section id="errors" title={TOC[6][1]}>
            <Text>{tx("Errors are JSON with a detail field that explains the cause.")}</Text>
            <Rows head={[t("Code"), t("Meaning")]} rows={[["401", t("The key is wrong, expired or revoked, or the header is missing.")], ["403", t("The key does not have the permission for this request.")], ["404", t("The record or the address does not exist.")], ["422", t("A value has the wrong format.")], ["429", t("Too many requests. Wait a minute and try again.")]].map(([c, m]) => [<Mono key="c">{c}</Mono>, m])} />
            <Text>{tx("Each key can make 120 requests a minute. Reports are limited to 10 in 5 minutes. If a key leaks, revoke it in API Keys and create a new one.")}</Text>
          </Section>
        </div>
      </div>
    </>
  );
}
