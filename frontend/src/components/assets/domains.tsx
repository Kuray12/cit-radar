"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CalendarClock, Download, Globe, Loader2, Mail, Plus, RefreshCw, Search, ShieldAlert, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Tile } from "@/components/assets/risk";
import { Badge, Button, buttonClass, DataTable, Dialog, Empty, ErrorNote, ExtLink, Field, Input, KV, Loading, Pager, Panel, Select, SeverityBadge, Textarea, type Column } from "@/components/ui";
import { api, get, url } from "@/lib/api";
import { ago, cn, countryName, dateTime, day, defang, num, safeUrl } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import { t, ts, tx } from "@/lib/i18n";
import type { CustomerDomain, DomainFacts, Lookalike, LookalikeStatus } from "@/lib/types";

const TECHNIQUE: Record<string, string> = {
  tld: t("Other domain ending"), homoglyph: t("Similar-looking characters"), foreign: t("Letters of another alphabet"), dictionary: t("Extra word"), omission: t("Missing letter"), transposition: t("Swapped letters"),
  repetition: t("Doubled letter"), hyphenation: t("Added hyphen"), subdomain: t("Joined address"), replacement: t("Neighbouring key"), vowel: t("Other vowel"), insertion: t("Extra letter"),
};
const REASON: Record<string, string> = {
  listed: t("Reported by a threat feed"), login: t("Has a password form"), brand: t("Mentions the customer"), official: t("Redirects to the official domain"), new30: t("Registered in the last 30 days"), new90: t("Registered in the last 90 days"),
  foreign: t("Looks identical through foreign letters"), mail: t("Can receive e-mail"), parked: t("Parked or for sale"), web: t("Has a website"), quiet: t("No website or e-mail"),
};
const STATUS: Record<LookalikeStatus, string> = { open: t("New"), acknowledged: t("Being investigated"), takedown: t("Takedown requested"), safe: t("Safe") };
const httpColor = (c: number | null | undefined) => (!c ? "var(--color-soft)" : c < 300 ? "var(--color-healthy)" : c < 400 ? "var(--color-blue)" : c < 500 ? "var(--color-medium)" : "var(--color-critical)");
const Http = ({ code }: { code: number | null | undefined }) => (code ? <Badge color={httpColor(code)}>{code}</Badge> : <span className="text-dim">{tx("No answer")}</span>);
const place = (c: string | null | undefined) => (c ? (/^[A-Z]{2}$/.test(c) ? countryName(c) : c) : "");

function AddDomain({ customer, onClose }: { customer: { id: number; name: string }; onClose: () => void }) {
  const { busy, run } = useAction("domains", "lookalikes", "customers");
  const [name, setName] = useState("");
  return (
    <Dialog open onClose={onClose} title={t("Add domain")} description={customer.name}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void run("save", () => api("POST", `/customers/${customer.id}/domains`, { name }), t("Domain added. The first scan has started.")).then((ok) => { if (ok) onClose(); }); }}>
        <Field label={t("Domain")} hint={t("The official domain of the customer, for example company.co.id. A full address also works.")}>{(id) => <Input id={id} required minLength={3} maxLength={300} placeholder="company.co.id" autoCapitalize="none" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <p className="text-xs text-dim">{tx("CIT RADAR builds hundreds of similar names, asks public DNS which of them exist, looks up their registration, and visits each site once a day. The customer's name is not sent.")}</p>
        <div className="flex justify-end gap-2"><Button onClick={onClose}>{tx("Cancel")}</Button><Button type="submit" variant="primary" busy={busy === "save"}>{tx("Add domain")}</Button></div>
      </form>
    </Dialog>
  );
}

function Facts({ data, name }: { data: DomainFacts; name: string }) {
  const w = data.whois ?? {}, d = data.dns, h = data.hosting ?? {}, web = data.web, r = w.registrant ?? {}, c = web?.certificate ?? {};
  const list = (v: string[] | undefined) => (v?.length ? v.join(", ") : null);
  const box = (title: string, body: ReactNode) => <section className="rounded-md border border-line bg-bg/40 p-3.5"><h3 className="mb-2.5 text-sm font-medium text-cyan">{title}</h3>{body}</section>;
  return (
    <div className="grid gap-3 lg:grid-cols-2">
      {box(t("Registration (WHOIS)"), w.error && !w.created ? <p className="text-[13px] text-soft">{tx("No registration data: {0}", ts(w.error))}</p> : <KV items={[
        [t("Registered on"), w.created && `${day(w.created)} (${ago(w.created)})`], [t("Last changed"), w.updated && day(w.updated)], [t("Expires on"), w.expires && day(w.expires)],
        [t("Registrar"), w.registrar && [w.registrar, place(w.registrar_country)].filter(Boolean).join(", ")], [t("Abuse contact"), [w.abuse_email, w.abuse_phone].filter(Boolean).join(", ")],
        [t("Registered by"), [r.organization ?? r.name, r.region, place(r.country)].filter(Boolean).join(", ") || tx("Hidden by the registry")], [t("Contact"), [r.email, r.phone].filter(Boolean).join(", ")],
        [t("Domain status"), list(w.status)], ["DNSSEC", w.dnssec === true ? t("Signed") : w.dnssec === false ? t("Not signed") : null], [t("Source"), w.source && `${w.source}, ${w.server}`]]} />)}
      {box(t("Website"), !web || web.status === null ? <p className="text-[13px] text-soft">{data.ip ? tx("The server does not answer on HTTP or HTTPS.") : tx("The domain has no address, so there is no website.")}</p> : <KV items={[
        [t("HTTP status"), <span key="s" className="flex flex-wrap items-center gap-1.5">{web.hops?.map((x, i) => <Badge key={i} color={httpColor(x.status)}>{x.status}</Badge>)}</span>],
        [t("Page title"), web.title], [t("Final address"), web.final_url && <span className="break-all">{defang(web.final_url)}</span>], [t("Web server"), web.server],
        [t("Password form"), web.login ? <span className="text-critical">{tx("Yes")}</span> : t("No")], [t("Mentions the customer"), web.brand?.length ? <span className="text-critical">{web.brand.join(", ")}</span> : t("No")],
        [t("Certificate"), c.issuer ? `${c.issuer}, ${day(c.from)} – ${day(c.until)}` : t("None")], [t("Certificate names"), list(c.names)]]} />)}
      {box(t("Hosting"), data.ip ? <KV items={[[t("IP address"), data.ip], [t("Location of the server"), place(data.country) || t("Unknown")], [t("Network owner"), h.owner], ["ASN", h.asn], [t("Network"), h.network]]} /> : <p className="text-[13px] text-soft">{tx("The domain has no address.")}</p>)}
      {box("DNS", <KV items={[["A", list(d?.a)], ["AAAA", list(d?.aaaa)], [t("Name servers"), list(d?.ns)], [t("Mail servers (MX)"), list(d?.mx) ?? t("None")], ["SPF", d?.spf && <span className="break-all">{d.spf}</span>], ["DMARC", d?.dmarc && d.dmarc]]} />)}
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-[13px] lg:col-span-2"><span className="text-dim">{tx("Check at")}</span>
        {[["urlscan.io", `https://urlscan.io/domain/${name}`], ["VirusTotal", `https://www.virustotal.com/gui/domain/${name}`], [t("Certificates"), `https://crt.sh/?q=${name}`]].map(([label, href]) => <ExtLink key={label} href={safeUrl(href)}>{label}</ExtLink>)}</p>
      <p className="text-xs text-dim lg:col-span-2">{tx("The server location is where the site is hosted, not where its owner lives.")}</p>
    </div>
  );
}

function Detail({ id, manage, onClose }: { id: number; manage: boolean; onClose: () => void }) {
  const { data: x, error } = useQuery({ queryKey: ["lookalikes", "one", id], queryFn: () => get<Lookalike>(`/lookalikes/${id}`) });
  const { busy, run } = useAction("lookalikes", "domains", "customers");
  const [edit, setEdit] = useState<{ status: LookalikeStatus; note: string } | null>(null);
  const f = edit ?? { status: x?.status ?? "open", note: x?.note ?? "" };
  return (
    <Dialog open wide onClose={onClose} title={x ? defang(x.display) : t("Look-alike domain")} description={x ? t("Resembles {0}: {1}", x.domain, TECHNIQUE[x.technique] ?? x.technique) : undefined}>
      {error ? <ErrorNote error={error} /> : !x ? <Loading /> : <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-1.5">{x.risk ? <SeverityBadge value={x.risk} /> : <Badge>{tx("Being checked")}</Badge>}{x.reasons.map((r) => <Badge key={r}>{REASON[r] ?? r}</Badge>)}{x.gone_at && <Badge>{tx("No longer registered since {0}", day(x.gone_at))}</Badge>}</div>
        {x.display !== x.name && <p className="text-[13px] text-soft">{tx("Written in DNS as {0}", x.name)}</p>}
        <Facts data={{ ...x.data, country: x.country }} name={x.name} />
        {(x.risk === "critical" || x.risk === "high") && x.status !== "safe" && <div className="rounded-md border border-high/40 bg-high/10 p-3.5 text-[13px]"><h3 className="mb-1.5 font-medium text-high">{tx("What to do")}</h3><ol className="list-decimal space-y-1 pl-4 text-[#d5e6f2]">
          <li>{tx("Confirm with the customer that this domain is not theirs.")}</li><li>{tx("Block it on the e-mail gateway, proxy and DNS, and search the logs for visits.")}</li>
          <li>{x.data?.whois?.abuse_email ? tx("Report abuse to the registrar at {0} with a screenshot.", x.data.whois.abuse_email) : tx("Report abuse to the registrar with a screenshot.")}</li><li>{tx("Warn staff and customers if the site copies the brand.")}</li></ol></div>}
        {manage ? <form className="grid gap-3 rounded-md border border-line p-3.5 sm:grid-cols-[180px_1fr_auto] sm:items-end" onSubmit={(e) => { e.preventDefault(); void run("save", () => api("PUT", `/lookalikes/${x.id}`, f), t("Saved")).then((ok) => { if (ok) onClose(); }); }}>
          <Field label={t("Status")}>{(i) => <Select id={i} value={f.status} onChange={(e) => setEdit({ ...f, status: e.target.value as LookalikeStatus })}>{Object.entries(STATUS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>}</Field>
          <Field label={t("Note (optional)")}>{(i) => <Textarea id={i} rows={1} maxLength={2000} value={f.note} onChange={(e) => setEdit({ ...f, note: e.target.value })} />}</Field>
          <Button type="submit" variant="primary" busy={busy === "save"}>{tx("Save")}</Button>
        </form> : x.note && <p className="text-[13px]">{x.note}</p>}
        <p className="text-xs text-dim">{tx("First found {0}, last checked {1}", dateTime(x.first_seen), x.checked_at ? dateTime(x.checked_at) : "—")}{x.handled_by && `. ${t("Last change by {0}", x.handled_by)}`}</p>
      </div>}
    </Dialog>
  );
}

function DomainCard({ d, manage, active, onPick, onDetail }: { d: CustomerDomain; manage: boolean; active: boolean; onPick: () => void; onDetail: () => void }) {
  const { busy, run } = useAction("domains", "lookalikes", "customers");
  const w = d.profile.whois ?? {}, working = d.status === "pending" || d.status === "scanning";
  const [soon] = useState(() => Date.now() + 30 * 86_400_000);
  const c = d.counts;
  return (
    <li className={cn("panel flex flex-col gap-3 p-4", active && "border-cyan/70")}>
      <div className="flex items-start gap-3">
        <span className="grid size-10 shrink-0 place-items-center rounded-lg border border-cyan/40 bg-cyan/10 text-cyan" aria-hidden><Globe className="size-5" /></span>
        <div className="min-w-0 flex-1"><h3 className="text-[15px] font-medium break-all">{d.display}</h3><p className="text-xs text-dim">{working ? tx("Scanning") : d.checked_at ? tx("Scanned {0}", ago(d.checked_at)) : ""}</p></div>
        {manage && <span className="-mt-1 -mr-2 flex shrink-0">
          <Button size="icon" variant="ghost" busy={busy === "scan"} disabled={working} aria-label={t("Scan {0} now", d.name)} title={t("Scan now")} onClick={() => void run("scan", () => api("POST", `/domains/${d.id}/scan`), t("The scan has started"))}><RefreshCw className="size-4" /></Button>
          <Button size="icon" variant="ghost" aria-label={t("Delete {0}", d.name)} onClick={() => { if (confirm(t("Stop monitoring {0} and delete its results?", d.name))) void run("del", () => api("DELETE", `/domains/${d.id}`), t("Domain deleted")); }}><Trash2 className="size-4" /></Button></span>}
      </div>
      {working && <p className="flex items-center gap-2 text-[13px] text-cyan"><Loader2 className="size-4 animate-spin" aria-hidden />{c.waiting ? tx("Checking {0} registered look-alikes", num(c.waiting)) : tx("Searching similar names")}</p>}
      {d.error && !working && <p className="flex gap-2 text-xs text-medium"><AlertTriangle className="mt-px size-3.5 shrink-0" aria-hidden />{ts(d.error)}</p>}
      {(d.checked_at || c.registered > 0) && <p className="text-[13px] text-soft">{tx("{0} of {1} similar names are registered", num(c.registered), num(d.candidates))}</p>}
      <div className="flex flex-wrap gap-1.5">{(["critical", "high", "medium"] as const).map((k) => c[k] > 0 && <Badge key={k} color={`var(--color-${k})`}>{k === "critical" ? tx("Critical") : k === "high" ? tx("High") : tx("Medium")}: {num(c[k])}</Badge>)}</div>
      {w.expires && <p className={cn("flex items-center gap-2 text-xs", new Date(w.expires).getTime() < soon ? "text-critical" : "text-dim")}><CalendarClock className="size-3.5 shrink-0" aria-hidden />{tx("Registration ends {0}", day(w.expires))}</p>}
      <div className="mt-auto flex items-center justify-between gap-3 border-t border-line/60 pt-3 text-xs">
        {d.profile.whois ? <button type="button" onClick={onDetail} className="font-medium text-cyan hover:underline">{tx("Domain details")}</button> : <span />}
        <button type="button" onClick={onPick} className="font-medium text-cyan hover:underline">{active ? tx("Show all domains") : tx("Show its look-alikes")}</button>
      </div>
    </li>
  );
}

export function Domains({ customer, manage }: { customer: { id: number; name: string }; manage: boolean }) {
  const qc = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const [official, setOfficial] = useState<CustomerDomain | null>(null);
  const [f, setF] = useState({ domain: "", risk: "", status: "active", q: "", state: "registered", sort: "risk", order: "desc" as "asc" | "desc", page: 1 });
  const set = (v: Partial<typeof f>) => setF({ ...f, page: 1, ...v });
  const { data, error } = useQuery({
    queryKey: ["domains", customer.id],
    queryFn: async () => { const rows = await get<CustomerDomain[]>(`/customers/${customer.id}/domains`); void qc.invalidateQueries({ queryKey: ["lookalikes", customer.id] }); return rows; },
    refetchInterval: (s) => (s.state.data?.some((d) => d.status === "pending" || d.status === "scanning") ? 4000 : 60_000),
  });
  const list = useQuery({ queryKey: ["lookalikes", customer.id, f], queryFn: () => get<{ items: Lookalike[]; total: number; page: number; size: number }>(`/customers/${customer.id}/lookalikes`, f), enabled: !!data?.length, placeholderData: (p) => p });
  if (error) return <ErrorNote error={error} />;
  if (!data) return <Loading />;
  const add = manage && <Button variant="primary" onClick={() => setAdding(true)}><Plus className="size-4" aria-hidden />{tx("Add domain")}</Button>;
  const sum = (g: (d: CustomerDomain) => number) => data.reduce((n, d) => n + g(d), 0);
  const columns: Column<Lookalike>[] = [
    { key: "name", head: t("Look-alike domain"), sort: "name", cell: (x) => <span className="block min-w-0"><button type="button" onClick={() => setOpen(x.id)} className="text-left font-medium break-all text-cyan hover:underline">{defang(x.display)}</button><span className="block text-xs text-dim">{TECHNIQUE[x.technique] ?? x.technique}{data.length > 1 && `, ${x.domain}`}</span></span> },
    { key: "risk", head: t("Risk"), sort: "risk", cell: (x) => <span className="block">{x.risk ? <SeverityBadge value={x.risk} /> : <span className="flex items-center gap-1.5 text-xs text-cyan"><Loader2 className="size-3.5 animate-spin" aria-hidden />{tx("Being checked")}</span>}<span className="mt-1 block text-xs text-dim">{x.reasons.filter((r) => r !== "web" && r !== "mail").slice(0, 2).map((r) => REASON[r] ?? r).join(", ")}</span></span> },
    { key: "registered", head: t("Registered on"), sort: "registered_at", cell: (x) => <span className="block">{day(x.registered_at)}<span className="block text-xs text-dim">{x.registrar}</span></span> },
    { key: "http", head: t("HTTP status"), sort: "http_status", cell: (x) => <span className="block"><Http code={x.http_status} />{x.title && <span className="mt-1 block max-w-52 truncate text-xs text-dim" title={x.title}>{x.title}</span>}</span> },
    { key: "country", head: t("Hosted in"), sort: "country", cell: (x) => <span className="block">{place(x.country) || "—"}{x.ip && <span className="block text-xs text-dim">{x.ip}</span>}</span> },
    { key: "mail", head: t("E-mail"), cell: (x) => (x.mail ? <span className="inline-flex items-center gap-1.5"><Mail className="size-3.5 text-medium" aria-hidden />{tx("Active")}</span> : "—") },
    { key: "status", head: t("Status"), cell: (x) => <Badge color={x.status === "safe" ? "var(--color-healthy)" : x.status === "open" ? "var(--color-cyan)" : "var(--color-medium)"}>{STATUS[x.status]}</Badge> },
  ];
  return (
    <>
      {!data.length ? <Empty title={t("No domains yet")}><p className="mx-auto mb-4 max-w-md">{tx("Add the customer's official domain. Registered names that resemble it are found, with their registration, website status and hosting.")}</p>{add}</Empty> : <>
        <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Tile label={t("Monitored domains")} value={data.length} icon={Globe} />
          <Tile label={t("Registered look-alikes")} value={sum((d) => d.counts.registered)} icon={Search} />
          <Tile label={t("Critical and high risk")} value={sum((d) => d.counts.critical + d.counts.high)} icon={ShieldAlert} tone="text-critical" />
          <Tile label={t("Medium risk")} value={sum((d) => d.counts.medium)} icon={AlertTriangle} tone="text-medium" />
        </div>
        <ul className="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
          {data.map((d) => <DomainCard key={d.id} d={d} manage={manage} active={f.domain === String(d.id)} onPick={() => set({ domain: f.domain === String(d.id) ? "" : String(d.id) })} onDetail={() => setOfficial(d)} />)}
          {manage && <li className="grid"><button type="button" onClick={() => setAdding(true)} className="flex min-h-36 flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-line-2 text-[13px] text-soft transition-colors hover:border-cyan hover:text-cyan"><Plus className="size-5" aria-hidden />{tx("Add domain")}</button></li>}
        </ul>
        <Panel title={t("Look-alike domains (typosquatting)")} action={<a href={url(`/customers/${customer.id}/lookalikes/export.csv`)} download className={buttonClass()}><Download className="size-4" aria-hidden />CSV</a>}>
          <div className="filters mb-3 flex flex-wrap gap-2">
            <Input className="w-56" value={f.q} maxLength={120} placeholder={t("Domain, registrar or IP")} aria-label={t("Search")} onChange={(e) => set({ q: e.target.value })} />
            <Select aria-label={t("Risk")} value={f.risk} onChange={(e) => set({ risk: e.target.value })}><option value="">{t("All risks")}</option><option value="danger">{t("Critical and high risk")}</option><option value="medium">{t("Medium")}</option><option value="low">{t("Low")}</option></Select>
            <Select aria-label={t("Status")} value={f.status} onChange={(e) => set({ status: e.target.value })}><option value="active">{t("Without safe ones")}</option><option value="">{t("All statuses")}</option>{Object.entries(STATUS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>
            <Select aria-label={t("Registration")} value={f.state} onChange={(e) => set({ state: e.target.value })}><option value="registered">{t("Registered now")}</option><option value="gone">{t("No longer registered")}</option></Select>
          </div>
          {list.error ? <ErrorNote error={list.error} /> : !list.data ? <Loading /> : !list.data.items.length ? <Empty title={sum((d) => d.counts.registered) ? t("Nothing matches these filters.") : t("No registered look-alike found yet")} /> : <>
            <DataTable rows={list.data.items} columns={columns} rowKey={(x) => x.id} sort={{ by: f.sort, dir: f.order }} onSort={(by) => set({ sort: by, order: f.sort === by && f.order === "desc" ? "asc" : "desc" })} />
            <Pager page={list.data.page} size={list.data.size} total={list.data.total} onPage={(page) => setF({ ...f, page })} />
          </>}
          <p className="mt-3 text-xs text-dim">{tx("A similar name is not proof of bad intent: many belong to other companies. The risk comes from evidence such as a password form, the customer's name on the page, or a recent registration.")}</p>
        </Panel>
      </>}
      {adding && <AddDomain customer={customer} onClose={() => setAdding(false)} />}
      {open !== null && <Detail key={open} id={open} manage={manage} onClose={() => setOpen(null)} />}
      {official && <Dialog open wide onClose={() => setOfficial(null)} title={official.display} description={t("Official domain of {0}", customer.name)}><Facts data={official.profile} name={official.name} /></Dialog>}
    </>
  );
}
