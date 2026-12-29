"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Loader2, Pencil, Plus, Siren, Trash2 } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { CountCell } from "@/components/assets/alert-parts";
import { AssetForm } from "@/components/assets/asset-form";
import { Gate, useMe } from "@/components/shell/me";
import { Button, buttonClass, DataTable, Dialog, Empty, ErrorNote, Field, Input, Loading, PageHeader, Panel, Textarea } from "@/components/ui";
import { api, get } from "@/lib/api";
import { ago, cn, num } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Asset, Customer } from "@/lib/types";
import Link from "next/link";

const NOTE: Record<string, string> = {
  scheme: t("The version is written differently from the CVE records, so most CVEs cannot be compared. Enter the build number."),
  general: t("Enter the complete version to compare all CVEs."),
};

function CustomerForm({ customer, onClose, onSaved }: { customer: Customer | null; onClose: () => void; onSaved: (id: number) => void }) {
  const { busy, run } = useAction("customers", "asset-alerts");
  const [f, setF] = useState({ name: customer?.name ?? "", note: customer?.note ?? "" });
  return (
    <Dialog open onClose={onClose} title={customer ? t("Edit customer") : t("Add customer")}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); let id = 0; void run("save", async () => { id = (await api<{ id: number }>(customer ? "PUT" : "POST", `/customers${customer ? `/${customer.id}` : ""}`, f)).id; }, t("Customer saved")).then((ok) => { if (ok) { onSaved(id); onClose(); } }); }}>
        <Field label={t("Customer name")} hint={t("The name is also compared with the victims that ransomware groups and news report.")}>{(id) => <Input id={id} required minLength={2} maxLength={160} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
        <Field label={t("Note (optional)")}>{(id) => <Textarea id={id} rows={2} maxLength={1000} value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} />}</Field>
        <div className="flex justify-end gap-2"><Button onClick={onClose}>{tx("Cancel")}</Button><Button type="submit" variant="primary" busy={busy === "save"}>{tx("Save customer")}</Button></div>
      </form>
    </Dialog>
  );
}

function Assets({ customer, manage }: { customer: Customer; manage: boolean }) {
  const qc = useQueryClient();
  const { run } = useAction("assets", "customers", "asset-alerts");
  const [form, setForm] = useState<Asset | "new" | null>(null);
  const { data, error } = useQuery({
    queryKey: ["assets", customer.id],
    queryFn: async () => { const rows = await get<Asset[]>("/assets", { customer_id: customer.id }); void qc.invalidateQueries({ queryKey: ["asset-alerts"] }); return rows; },
    refetchInterval: (q) => (q.state.data?.some((a) => !a.scanned_at || a.history_pending) ? 4000 : 60_000),
  });
  const alerts = (a: Asset, extra = "") => `/assets/alerts?customer=${customer.id}&asset=${a.id}${extra}`;
  return (
    <Panel title={customer.name} icon={<Building2 className="size-5 text-cyan" aria-hidden />} action={<span className="flex flex-wrap gap-2">
      <Link href={`/assets/alerts?customer=${customer.id}`} className={buttonClass()}><Siren className="size-4" aria-hidden />{tx("Alerts")}</Link>
      {manage && <Button variant="primary" onClick={() => setForm("new")}><Plus className="size-4" aria-hidden />{tx("Add asset")}</Button>}</span>}>
      {customer.note && <p className="mb-2 text-[13px] text-soft">{customer.note}</p>}
      {error ? <ErrorNote error={error} /> : !data ? <Loading /> : !data.length ? <Empty title={t("No assets yet")}>{tx("Add the devices and software of this customer. Threats that affect them appear as alerts.")}</Empty> : (
        <DataTable rows={data} rowKey={(a) => a.id} columns={[
          { key: "n", head: t("Asset name"), cell: (a) => <><span className="font-medium">{a.name}</span>{a.model && <div className="text-xs text-dim">{a.model}</div>}</> },
          { key: "v", head: t("Version"), cell: (a) => <>{a.version}{a.version_note && <p className="max-w-56 text-xs text-medium">{NOTE[a.version_note]}</p>}</> },
          { key: "p", head: t("Compared with"), cell: (a) => (a.products.length ? <span className="text-soft">{a.products.map((p) => p.product).join(", ")}</span> : <span className="text-medium">{tx("Product not recognised. Edit the asset to choose it.")}</span>) },
          { key: "a", head: t("Affected"), right: true, cell: (a) => (a.scanned_at ? <CountCell value={a.alerts.affected} tone="text-critical" href={alerts(a)} /> : <Loader2 className="ml-auto size-4 animate-spin text-cyan" aria-label={t("Comparing")} />) },
          { key: "k", head: t("Exploited (KEV)"), right: true, cell: (a) => <CountCell value={a.alerts.kev} tone="text-critical" href={alerts(a, "&kev=1")} /> },
          { key: "c", head: t("Needs check"), right: true, cell: (a) => <CountCell value={a.alerts.check} tone="text-medium" href={alerts(a, "&state=check")} /> },
          { key: "s", head: t("Compared"), cell: (a) => <span className="text-xs whitespace-nowrap text-dim">{a.history_pending ? <span className="flex items-center gap-1.5 text-cyan"><Loader2 className="size-3.5 animate-spin" aria-hidden />{tx("Loading older CVEs from NVD")}</span> : a.scanned_at ? ago(a.scanned_at) : tx("Comparing")}</span> },
          ...(manage ? [{ key: "x", head: "", cell: (a: Asset) => <span className="flex"><Button size="icon" variant="ghost" aria-label={t("Edit {0}", a.name)} onClick={() => setForm(a)}><Pencil className="size-4" /></Button><Button size="icon" variant="ghost" aria-label={t("Delete {0}", a.name)} onClick={() => { if (confirm(t("Delete the asset \"{0}\" and its alerts?", a.name))) void run("del", () => api("DELETE", `/assets/${a.id}`), t("Asset deleted")); }}><Trash2 className="size-4" /></Button></span> }] : []),
        ]} />
      )}
      {form && <AssetForm customer={customer} asset={form === "new" ? null : form} onClose={() => setForm(null)} />}
    </Panel>
  );
}

function View() {
  const manage = useMe().can("assets.manage");
  const router = useRouter();
  const picked = Number(useSearchParams().get("customer"));
  const { run } = useAction("customers", "asset-alerts");
  const [q, setQ] = useState("");
  const [form, setForm] = useState<Customer | "new" | null>(null);
  const { data, error } = useQuery({ queryKey: ["customers"], queryFn: () => get<Customer[]>("/customers"), refetchInterval: 30_000 });
  const current = data?.find((c) => c.id === picked) ?? data?.[0];
  const pick = (id: number) => router.replace(`/assets?customer=${id}`, { scroll: false });
  const add = manage && <Button variant="primary" onClick={() => setForm("new")}><Plus className="size-4" aria-hidden />{tx("Add customer")}</Button>;
  return (
    <>
      <PageHeader title={t("Customers & Assets")} description={t("Register what your customers run. Every asset is compared with new vulnerabilities, campaigns, threat actors and attacks.")} actions={add} />
      {error ? <ErrorNote error={error} /> : !data ? <Loading /> : !current ? <section className="panel p-3"><Empty title={t("No customers yet")}>{tx("Start with a customer, then add its assets.")}</Empty></section> : (
        <div className="grid gap-3 xl:grid-cols-[280px_minmax(0,1fr)]">
          <Panel title={t("Customers ({0})", num(data.length))} bodyClass="px-2 pb-2">
            {data.length > 8 && <Input className="mb-2" value={q} placeholder={t("Search a customer")} aria-label={t("Search a customer")} onChange={(e) => setQ(e.target.value)} />}
            <ul className="max-h-[70dvh] space-y-0.5 overflow-y-auto">
              {data.filter((c) => c.name.toLowerCase().includes(q.trim().toLowerCase())).map((c) => (
                <li key={c.id} className={cn("group flex items-center rounded-md", c.id === current.id ? "bg-panel-2" : "hover:bg-panel-2/60")}>
                  <button type="button" aria-current={c.id === current.id} onClick={() => pick(c.id)} className="min-w-0 flex-1 px-2.5 py-2 text-left">
                    <span className={cn("block truncate text-[13.5px] font-medium", c.id === current.id && "text-cyan")}>{c.name}</span>
                    <span className="text-xs text-dim">{tx("{0} assets", num(c.assets))}{c.alerts.affected > 0 && <span className="text-critical">, {tx("{0} alerts", num(c.alerts.affected))}</span>}</span>
                  </button>
                  {manage && <span className="flex pr-1 opacity-60 group-hover:opacity-100"><Button size="icon" variant="ghost" aria-label={t("Edit {0}", c.name)} onClick={() => setForm(c)}><Pencil className="size-3.5" /></Button><Button size="icon" variant="ghost" aria-label={t("Delete {0}", c.name)} onClick={() => { if (confirm(t("Delete \"{0}\" with all its assets and alerts?", c.name))) void run("del", () => api("DELETE", `/customers/${c.id}`), t("Customer deleted")); }}><Trash2 className="size-3.5" /></Button></span>}
                </li>
              ))}
            </ul>
          </Panel>
          <Assets key={current.id} customer={current} manage={manage} />
        </div>
      )}
      {form && <CustomerForm customer={form === "new" ? null : form} onClose={() => setForm(null)} onSaved={pick} />}
    </>
  );
}
export default function Page() { return <Gate perm="assets.read"><View /></Gate>; }
