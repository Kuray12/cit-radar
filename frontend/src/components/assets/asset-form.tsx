"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { Plus, Search, X } from "lucide-react";
import { useEffect, useState } from "react";
import { useToast } from "@/components/providers";
import { Button, Dialog, Field, Input } from "@/components/ui";
import { api, get } from "@/lib/api";
import { num } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Asset, AssetProduct } from "@/lib/types";

function useLater<T>(value: T, ms = 350): T {
  const [late, setLate] = useState(value);
  useEffect(() => { const id = setTimeout(() => setLate(value), ms); return () => clearTimeout(id); }, [value, ms]);
  return late;
}
const nameOf = (p: AssetProduct) => (p.product.toLowerCase().startsWith((p.vendor.split(" ")[0] ?? "").toLowerCase()) || p.vendor.toLowerCase() === "n/a" ? p.product : `${p.vendor} ${p.product}`);

function ProductPicker({ value, onChange }: { value: AssetProduct[]; onChange: (v: AssetProduct[]) => void }) {
  const toast = useToast();
  const [q, setQ] = useState("");
  const [nvd, setNvd] = useState<{ q: string; items: AssetProduct[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const late = useLater(q.trim());
  const { data } = useQuery({ queryKey: ["asset-products", "search", late], queryFn: () => get<AssetProduct[]>("/assets/products", { q: late }), enabled: late.length > 1 });
  const items = (nvd?.q === late ? nvd.items : data ?? []).filter((p) => !value.some((v) => v.key === p.key && v.vendor === p.vendor));
  const ask = async () => {
    setBusy(true);
    try { setNvd({ q: late, items: await api<AssetProduct[]>("POST", "/assets/products/nvd", { q: late }) }); } catch (e) { toast(e as Error); }
    setBusy(false);
  };
  return (
    <div className="space-y-2">
      <span className="relative block"><Search className="pointer-events-none absolute top-2 left-2.5 size-4 text-dim" aria-hidden /><Input className="pl-8" value={q} maxLength={80} aria-label={t("Search a product")} placeholder={t("Search a product, for example FortiOS or Tomcat")} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") e.preventDefault(); }} /></span>
      {late.length > 1 && (data || nvd) && (
        <div className="rounded-md border border-line">
          <ul className="max-h-44 overflow-y-auto">
            {items.map((p) => (
              <li key={`${p.key}|${p.vendor}`}><button type="button" onClick={() => { onChange([...value, p].slice(0, 8)); setQ(""); }} className="flex w-full items-center justify-between gap-3 px-3 py-1.5 text-left text-[13px] hover:bg-panel-2">
                <span className="flex min-w-0 items-center gap-2"><Plus className="size-3.5 shrink-0 text-cyan" aria-hidden /><span className="truncate">{nameOf(p)}</span></span><span className="shrink-0 text-xs text-dim">{tx("{0} CVEs", num(p.cves ?? 0))}</span>
              </button></li>
            ))}
            {!items.length && <li className="px-3 py-2 text-[13px] text-soft">{nvd?.q === late ? tx("NVD has no product with this name either.") : tx("No stored CVE names this product.")}</li>}
          </ul>
          {nvd?.q !== late && late.length > 2 && <div className="border-t border-line px-3 py-2"><Button busy={busy} onClick={() => void ask()}><Search className="size-3.5" aria-hidden />{tx("Search \"{0}\" at NVD", late)}</Button><p className="mt-1 text-xs text-dim">{tx("Only the words you typed here are sent to NVD.")}</p></div>}
        </div>
      )}
    </div>
  );
}

export function AssetForm({ customer, asset, onClose }: { customer: { id: number; name: string }; asset: Asset | null; onClose: () => void }) {
  const { busy, run } = useAction("assets", "customers", "asset-alerts");
  const [f, setF] = useState({ name: asset?.name ?? "", model: asset?.model ?? "", version: asset?.version ?? "" });
  const [chosen, setChosen] = useState<AssetProduct[] | null>(asset && !asset.auto ? asset.products : null);
  const late = useLater(`${f.name.trim()}\n${f.model.trim()}`);
  const [name = "", model = ""] = late.split("\n");
  const { data: found } = useQuery({ queryKey: ["asset-products", "name", late], queryFn: () => get<AssetProduct[]>("/assets/products", { name, model }), enabled: name.length > 1, placeholderData: (p) => p });
  const products = chosen ?? (name.length > 1 ? found ?? [] : []);
  const known = chosen !== null || (name.length > 1 && !!found);
  const windows = products.some((p) => p.key.startsWith("windows")) && f.version !== "" && !/^(10|6)\.\d/.test(f.version.trim());
  const body = { customer_id: customer.id, ...f, products: chosen?.map(({ key, vendor, product }) => ({ key, vendor, product })) ?? null };
  return (
    <Dialog open onClose={onClose} title={asset ? t("Edit asset") : t("Add asset")} description={customer.name}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void run("save", () => api(asset ? "PUT" : "POST", `/assets${asset ? `/${asset.id}` : ""}`, body), t("Asset saved. It is being compared with the threat data.")).then((ok) => { if (ok) onClose(); }); }}>
        <Field label={t("Asset name")} hint={t("Use the product name, or put it in Model: FortiGate, Windows Server 2019, Apache Tomcat")}>{(id) => <Input id={id} required minLength={2} maxLength={160} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
        <Field label={t("Model (optional)")}>{(id) => <Input id={id} maxLength={160} placeholder="FortiGate 100F" value={f.model} onChange={(e) => setF({ ...f, model: e.target.value })} />}</Field>
        <Field label={t("Version")} hint={windows ? t("For Windows, enter the build number such as 10.0.17763.6414. The command \"ver\" shows it.") : t("As complete as possible, for example 7.2.5 instead of 7.2")}>{(id) => <Input id={id} required maxLength={80} placeholder="7.2.5" value={f.version} onChange={(e) => setF({ ...f, version: e.target.value })} />}</Field>
        <div className="space-y-2 rounded-md border border-line bg-bg/40 p-3">
          <div className="flex items-center justify-between gap-3"><p className="text-[13px] font-medium">{tx("Compared with the CVEs of")}</p>
            {chosen === null ? <button type="button" className="text-xs text-cyan hover:underline" onClick={() => setChosen(products)}>{tx("Change")}</button> : <button type="button" className="text-xs text-cyan hover:underline" onClick={() => setChosen(null)}>{tx("Recognise automatically")}</button>}
          </div>
          {products.length > 0 && <ul className="flex flex-wrap gap-1.5">{products.map((p) => (
            <li key={`${p.key}|${p.vendor}`} className="flex items-center gap-1.5 rounded border border-cyan/40 bg-cyan/10 px-2 py-1 text-xs">{nameOf(p)}
              {chosen && <button type="button" aria-label={t("Remove {0}", nameOf(p))} onClick={() => setChosen(chosen.filter((x) => x !== p))} className="text-soft hover:text-ink"><X className="size-3.5" /></button>}</li>))}</ul>}
          {!products.length && (known ? <p className="text-[13px] text-medium">{tx("No product recognised yet. Choose it here, otherwise no CVE can be compared with this asset.")}</p> : <p className="text-[13px] text-soft">{tx("Appears when you enter the name.")}</p>)}
          {(chosen !== null || (known && !products.length)) && <ProductPicker value={products} onChange={setChosen} />}
        </div>
        <div className="flex justify-end gap-2"><Button onClick={onClose}>{tx("Cancel")}</Button><Button type="submit" variant="primary" busy={busy === "save"}>{tx("Save asset")}</Button></div>
      </form>
    </Dialog>
  );
}
