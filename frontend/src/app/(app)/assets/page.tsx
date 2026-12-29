"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ArrowLeft, ArrowRight, Boxes, Building2, FileSpreadsheet, FileText, Flame, Loader2, Pencil, Plus, Search, SearchCheck, Siren, Trash2 } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState, type ReactNode } from "react";
import { AssetForm } from "@/components/assets/asset-form";
import { Domains } from "@/components/assets/domains";
import { ImportDialog } from "@/components/assets/import-dialog";
import { assetIcon, Avatar, RiskBar, Tile } from "@/components/assets/risk";
import { RiskPanel, ScoreBadge } from "@/components/assets/score";
import { Gate, useMe } from "@/components/shell/me";
import { Badge, Button, buttonClass, Dialog, Empty, ErrorNote, Field, Input, Loading, PageHeader, Tabs, Textarea } from "@/components/ui";
import { api, get } from "@/lib/api";
import { ago, num } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { AlertCounts, Asset, Customer } from "@/lib/types";

const NOTE: Record<string, string> = {
  scheme: t("The version is written differently from the CVE records, so most CVEs cannot be compared. Enter the build number."),
  general: t("Enter the complete version to compare all CVEs."),
};
const GRID = "grid gap-3 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4";
const byRisk = (a: { name: string; alerts: AlertCounts }, b: { name: string; alerts: AlertCounts }) =>
  ((b as Partial<Customer>).risk?.score ?? 0) - ((a as Partial<Customer>).risk?.score ?? 0) || b.alerts.kev - a.alerts.kev || b.alerts.critical - a.alerts.critical || b.alerts.affected - a.alerts.affected || a.name.localeCompare(b.name);
const matches = (q: string, ...texts: string[]) => texts.join(" ").toLowerCase().includes(q.trim().toLowerCase());

function CustomerForm({ customer, onClose, onSaved }: { customer: Customer | null; onClose: () => void; onSaved?: (id: number) => void }) {
  const { busy, run } = useAction("customers", "asset-alerts");
  const [f, setF] = useState({ name: customer?.name ?? "", note: customer?.note ?? "" });
  return (
    <Dialog open onClose={onClose} title={customer ? t("Edit customer") : t("Add customer")}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); let id = 0; void run("save", async () => { id = (await api<{ id: number }>(customer ? "PUT" : "POST", `/customers${customer ? `/${customer.id}` : ""}`, f)).id; }, t("Customer saved")).then((ok) => { if (ok) { onSaved?.(id); onClose(); } }); }}>
        <Field label={t("Customer name")} hint={t("The name is also compared with the victims that ransomware groups and news report.")}>{(id) => <Input id={id} required minLength={2} maxLength={160} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
        <Field label={t("Note (optional)")}>{(id) => <Textarea id={id} rows={2} maxLength={1000} value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} />}</Field>
        <div className="flex justify-end gap-2"><Button onClick={onClose}>{tx("Cancel")}</Button><Button type="submit" variant="primary" busy={busy === "save"}>{tx("Save customer")}</Button></div>
      </form>
    </Dialog>
  );
}

function Filter({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  return <span className="relative mb-3 block max-w-sm"><Search className="pointer-events-none absolute top-2 left-2.5 size-4 text-dim" aria-hidden /><Input className="pl-8" value={value} placeholder={label} aria-label={label} onChange={(e) => onChange(e.target.value)} /></span>;
}

const AddTile = ({ children, onClick }: { children: ReactNode; onClick: () => void }) => (
  <button type="button" onClick={onClick} className="flex min-h-36 flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-line-2 text-[13px] text-soft transition-colors hover:border-cyan hover:text-cyan"><Plus className="size-5" aria-hidden />{children}</button>
);

function Start({ title, action, customer }: { title: string; action: ReactNode; customer?: boolean }) {
  const steps = [
    [Building2, t("Add a customer"), t("The name is also compared with reported victims.")],
    [Boxes, t("Add its assets"), t("Asset name, model and version are enough.")],
    [Siren, t("Receive alerts"), t("When a vulnerability, campaign, threat actor or attack concerns an asset.")],
  ] as const;
  const shown = customer ? steps.slice(1) : steps;
  return (
    <section className="panel px-5 py-8">
      <h2 className="text-center text-base font-semibold">{title}</h2>
      <ol className="mx-auto mt-6 flex max-w-4xl flex-wrap justify-center gap-x-16 gap-y-6">
        {shown.map(([Icon, head, text]) => (
          <li key={head} className="flex w-60 flex-col items-center gap-1.5 text-center">
            <span className="grid size-12 place-items-center rounded-full border border-cyan/40 bg-cyan/10 text-cyan" aria-hidden><Icon className="size-5" /></span>
            <span className="mt-1 text-sm font-medium">{head}</span><span className="max-w-60 text-[13px] text-soft">{text}</span>
          </li>
        ))}
      </ol>
      {action && <div className="mt-7 flex justify-center">{action}</div>}
    </section>
  );
}

function Overview({ customers, manage }: { customers: Customer[]; manage: boolean }) {
  const router = useRouter();
  const [q, setQ] = useState("");
  const [adding, setAdding] = useState(false);
  const sum = (f: (c: Customer) => number) => customers.reduce((n, c) => n + f(c), 0);
  const shown = customers.filter((c) => matches(q, c.name, c.note)).sort(byRisk);
  const add = manage && <Button variant="primary" onClick={() => setAdding(true)}><Plus className="size-4" aria-hidden />{tx("Add customer")}</Button>;
  return (
    <>
      <PageHeader title={t("Customers & Assets")} description={t("Register the assets and domains of your customers. Assets are compared with new threats, and look-alike domains are searched every day.")} actions={customers.length > 0 && add} />
      {!customers.length ? <Start title={t("No customers yet")} action={add} /> : <>
        <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Tile label={t("Customers")} value={customers.length} icon={Building2} />
          <Tile label={t("Assets")} value={sum((c) => c.assets)} icon={Boxes} />
          <Tile label={t("Active alerts")} value={sum((c) => c.alerts.affected)} icon={Siren} tone="text-high" href="/assets/alerts" />
          <Tile label={t("Exploited (KEV)")} value={sum((c) => c.alerts.kev)} icon={Flame} tone="text-critical" href="/assets/alerts?kev=1" />
        </div>
        {customers.length > 6 && <Filter value={q} onChange={setQ} label={t("Search a customer")} />}
        <ul className={GRID}>
          {shown.map((c) => (
            <li key={c.id}>
              <Link href={`/assets?customer=${c.id}`} className="panel group flex h-full flex-col gap-4 p-4 transition-colors hover:border-cyan/60">
                <span className="flex items-center gap-3">
                  <Avatar counts={c.alerts} />
                  <span className="min-w-0 flex-1"><span className="block truncate text-[15px] font-medium group-hover:text-cyan" title={c.name}>{c.name}</span><span className="block truncate text-xs text-dim">{c.note || (!c.assets && tx("No assets yet"))}</span></span>
                  {c.risk ? <ScoreBadge risk={c.risk} /> : <ArrowRight className="size-4 shrink-0 text-dim transition-colors group-hover:text-cyan" aria-hidden />}
                </span>
                <RiskBar counts={c.alerts} />
                <span className="mt-auto flex flex-wrap gap-1.5">
                  {c.assets > 0 && <Badge>{tx("Assets: {0}", num(c.assets))}</Badge>}
                  {c.alerts.kev > 0 && <Badge color="var(--color-critical)">{tx("Exploited: {0}", num(c.alerts.kev))}</Badge>}
                  {c.alerts.check > 0 && <Badge color="var(--color-medium)">{tx("Needs check: {0}", num(c.alerts.check))}</Badge>}
                  {c.domains > 0 && <Badge>{tx("Domains: {0}", num(c.domains))}</Badge>}
                  {c.lookalikes > 0 && <Badge color="var(--color-high)">{tx("Dangerous look-alikes: {0}", num(c.lookalikes))}</Badge>}
                </span>
              </Link>
            </li>
          ))}
          {manage && !q && <li className="grid"><AddTile onClick={() => setAdding(true)}>{tx("Add customer")}</AddTile></li>}
        </ul>
        {!shown.length && <Empty title={t("Nothing matches these filters.")} />}
      </>}
      {adding && <CustomerForm customer={null} onClose={() => setAdding(false)} onSaved={(id) => router.push(`/assets?customer=${id}`)} />}
    </>
  );
}

function AssetCard({ asset: a, manage, onEdit, onDelete }: { asset: Asset; manage: boolean; onEdit: () => void; onDelete: () => void }) {
  const alerts = `/assets/alerts?customer=${a.customer_id}&asset=${a.id}`;
  return (
    <li className="panel flex flex-col gap-3 p-4">
      <div className="flex items-start gap-3">
        <Avatar icon={assetIcon(a)} counts={a.alerts} />
        <div className="min-w-0 flex-1"><h3 className="text-[15px] leading-snug font-medium break-words">{a.name}</h3><p className="text-xs break-words text-dim">{[a.model, t("Version {0}", a.version)].filter(Boolean).join(", ")}</p></div>
        {manage && <span className="-mt-1 -mr-2 flex shrink-0"><Button size="icon" variant="ghost" aria-label={t("Edit {0}", a.name)} onClick={onEdit}><Pencil className="size-4" /></Button><Button size="icon" variant="ghost" aria-label={t("Delete {0}", a.name)} onClick={onDelete}><Trash2 className="size-4" /></Button></span>}
      </div>
      {!a.scanned_at ? <p className="flex items-center gap-2 text-[13px] text-cyan"><Loader2 className="size-4 animate-spin" aria-hidden />{tx("Comparing")}</p>
        : !a.products.length ? <p className="text-[13px] text-medium">{tx("Product not recognised. Edit the asset to choose it.")}</p> : <RiskBar counts={a.alerts} />}
      {(a.alerts.kev > 0 || a.alerts.check > 0) && <div className="flex flex-wrap gap-1.5">
        {a.alerts.kev > 0 && <Link href={`${alerts}&kev=1`}><Badge color="var(--color-critical)" className="hover:underline">{tx("Exploited: {0}", num(a.alerts.kev))}</Badge></Link>}
        {a.alerts.check > 0 && <Link href={`${alerts}&state=check`}><Badge color="var(--color-medium)" className="hover:underline">{tx("Needs check: {0}", num(a.alerts.check))}</Badge></Link>}
      </div>}
      {a.version_note && <p className="flex gap-2 text-xs text-medium"><AlertTriangle className="mt-px size-3.5 shrink-0" aria-hidden />{NOTE[a.version_note]}</p>}
      <div className="mt-auto flex items-center justify-between gap-3 border-t border-line/60 pt-3 text-xs text-dim">
        {a.history_pending ? <span className="flex items-center gap-1.5 text-cyan"><Loader2 className="size-3.5 animate-spin" aria-hidden />{tx("Loading older CVEs from NVD")}</span> : <span className="min-w-0 truncate" title={a.products.map((p) => p.product).join(", ")}>{a.scanned_at ? tx("Compared {0}", ago(a.scanned_at)) : ""}</span>}
        {a.alerts.affected > 0 && <Link href={alerts} className="flex shrink-0 items-center gap-1 font-medium text-cyan hover:underline">{tx("View alerts")}<ArrowRight className="size-3.5" aria-hidden /></Link>}
      </div>
    </li>
  );
}

function CustomerView({ customer, manage }: { customer: Customer; manage: boolean }) {
  const canReport = useMe().can("reports.generate");
  const qc = useQueryClient();
  const router = useRouter();
  const { run } = useAction("assets", "customers", "asset-alerts");
  const [form, setForm] = useState<Asset | "new" | null>(null);
  const [editing, setEditing] = useState(false);
  const [importing, setImporting] = useState(false);
  const view = useSearchParams().get("view") === "domains" ? "domains" : "assets";
  const [q, setQ] = useState("");
  const { data, error } = useQuery({
    queryKey: ["assets", customer.id],
    queryFn: async () => {
      const rows = await get<Asset[]>("/assets", { customer_id: customer.id });
      void qc.invalidateQueries({ queryKey: ["asset-alerts"] });
      void qc.invalidateQueries({ queryKey: ["customers"] });
      return rows;
    },
    refetchInterval: (s) => (s.state.data?.some((a) => !a.scanned_at || a.history_pending) ? 4000 : 60_000),
  });
  const alerts = `/assets/alerts?customer=${customer.id}`;
  const add = manage && <Button variant="primary" onClick={() => setForm("new")}><Plus className="size-4" aria-hidden />{tx("Add asset")}</Button>;
  const bulk = manage && <Button onClick={() => setImporting(true)}><FileSpreadsheet className="size-4" aria-hidden />{tx("Import Excel/CSV")}</Button>;
  const remove = () => { if (confirm(t("Delete \"{0}\" with all its assets and alerts?", customer.name))) void run("del", () => api("DELETE", `/customers/${customer.id}`), t("Customer deleted")).then((ok) => { if (ok) router.replace("/assets"); }); };
  const shown = (data ?? []).filter((a) => matches(q, a.name, a.model, a.version, ...a.products.map((p) => p.product))).sort(byRisk);
  return (
    <>
      <Link href="/assets" className="mb-3 inline-flex items-center gap-1.5 text-[13px] text-soft hover:text-cyan"><ArrowLeft className="size-4" aria-hidden />{tx("All customers")}</Link>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-3.5"><Avatar counts={customer.alerts} large /><div className="min-w-0"><h1 className="text-xl font-semibold break-words">{customer.name}</h1>{customer.note && <p className="max-w-2xl text-[13px] text-soft">{customer.note}</p>}</div></div>
        <div className="flex flex-wrap gap-2">
          {manage && <><Button size="icon" aria-label={t("Edit customer")} title={t("Edit customer")} onClick={() => setEditing(true)}><Pencil className="size-4" /></Button><Button size="icon" aria-label={t("Delete {0}", customer.name)} title={t("Delete {0}", customer.name)} onClick={remove}><Trash2 className="size-4" /></Button></>}
          <Link href={alerts} className={buttonClass()}><Siren className="size-4" aria-hidden />{tx("Alerts")}</Link>
          {canReport && !!data?.length && <Link href={`/reports/generate?customer=${customer.id}`} className={buttonClass()}><FileText className="size-4" aria-hidden />{tx("Generate Report")}</Link>}
          {view === "assets" && !!data?.length && <>{bulk}{add}</>}
        </div>
      </div>
      <Tabs label={customer.name} value={view} onChange={(v) => router.replace(`/assets?customer=${customer.id}${v === "domains" ? "&view=domains" : ""}`, { scroll: false })}
        tabs={[["assets", t("Assets ({0})", num(data?.length ?? customer.assets))], ["domains", t("Domain Monitoring ({0})", num(customer.domains))]] as const} />
      {view === "domains" ? <Domains customer={customer} manage={manage} /> : error ? <ErrorNote error={error} /> : !data ? <Loading /> : <>
        {(data.length > 0 || customer.alerts.affected > 0) && <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Tile label={t("Assets")} value={data.length} icon={Boxes} />
          <Tile label={t("Active alerts")} value={customer.alerts.affected} icon={Siren} tone="text-high" href={alerts} />
          <Tile label={t("Exploited (KEV)")} value={customer.alerts.kev} icon={Flame} tone="text-critical" href={`${alerts}&kev=1`} />
          <Tile label={t("Needs check")} value={customer.alerts.check} icon={SearchCheck} tone="text-medium" href={`${alerts}&state=check`} />
        </div>}
        {data.length > 0 && <RiskPanel customer={customer} />}
        {!data.length ? <Start customer title={t("No assets yet")} action={manage && <span className="flex flex-wrap justify-center gap-2">{add}{bulk}</span>} /> : <>
          {data.length > 6 && <Filter value={q} onChange={setQ} label={t("Search an asset")} />}
          <ul className={GRID}>
            {shown.map((a) => <AssetCard key={a.id} asset={a} manage={manage} onEdit={() => setForm(a)} onDelete={() => { if (confirm(t("Delete the asset \"{0}\" and its alerts?", a.name))) void run("del", () => api("DELETE", `/assets/${a.id}`), t("Asset deleted")); }} />)}
            {manage && !q && <li className="grid"><AddTile onClick={() => setForm("new")}>{tx("Add asset")}</AddTile></li>}
          </ul>
          {!shown.length && <Empty title={t("Nothing matches these filters.")} />}
        </>}
      </>}
      {form && <AssetForm customer={customer} asset={form === "new" ? null : form} onClose={() => setForm(null)} />}
      {importing && <ImportDialog customer={customer} onClose={() => setImporting(false)} />}
      {editing && <CustomerForm customer={customer} onClose={() => setEditing(false)} />}
    </>
  );
}

function View() {
  const manage = useMe().can("assets.manage");
  const picked = Number(useSearchParams().get("customer"));
  const { data, error, isFetching } = useQuery({ queryKey: ["customers"], queryFn: () => get<Customer[]>("/customers"), refetchInterval: 30_000 });
  if (error) return <ErrorNote error={error} />;
  const current = data?.find((c) => c.id === picked);
  if (!data || (picked && !current && isFetching)) return <Loading />;
  return current ? <CustomerView key={current.id} customer={current} manage={manage} /> : <Overview customers={data} manage={manage} />;
}
export default function Page() { return <Gate perm="assets.read"><View /></Gate>; }
