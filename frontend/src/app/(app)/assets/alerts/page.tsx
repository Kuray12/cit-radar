"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { ClipboardList } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { AlertDialog, RESOLUTION, useAssignees } from "@/components/assets/alert-dialog";
import { reason, StateBadge } from "@/components/assets/alert-parts";
import { Gate, useMe } from "@/components/shell/me";
import { Badge, Button, DataTable, Empty, ErrorNote, Input, Loading, PageHeader, Pager, Select, SeverityBadge, Stat, TextLink, type Column } from "@/components/ui";
import { api, get } from "@/lib/api";
import { ago, day, dec, human, num, pct } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { AlertSummary, Asset, AssetAlert, Customer, Page as Paged } from "@/lib/types";

const KINDS = [["vulnerability", t("Vulnerabilities")], ["attack", t("Attacks and news")], ["campaign", t("Campaigns")], ["actor", t("Threat actors")]] as const;
const STATUS = { open: t("New"), acknowledged: t("Acknowledged"), resolved: t("Resolved") };

function View() {
  const manage = useMe().can("assets.manage");
  const router = useRouter();
  const params = useSearchParams();
  const { busy, run } = useAction("asset-alerts", "customers", "assets");
  const [q, setQ] = useState(params.get("q") ?? "");
  const [picked, setPicked] = useState<number[]>([]);
  const [open, setOpen] = useState<number | null>(null);
  const people = useAssignees();
  const f = {
    customer: params.get("customer") ?? "", asset: params.get("asset") ?? "", kind: params.get("kind") ?? "", severity: params.get("severity") ?? "",
    state: params.get("state") ?? "certain", status: params.get("status") ?? "active", kev: params.get("kev") === "1", due: params.get("due") ?? "", assigned: params.get("assigned") ?? "", q: params.get("q") ?? "", page: Number(params.get("page")) || 1,
  };
  const set = (change: Record<string, string>) => {
    const p = new URLSearchParams(params);
    p.delete("page");
    for (const [k, v] of Object.entries(change)) { if (v) p.set(k, v); else p.delete(k); }
    setPicked([]);
    router.replace(`/assets/alerts${p.size ? `?${p}` : ""}`, { scroll: false });
  };
  const { data, error } = useQuery({ queryKey: ["asset-alerts", "list", f], queryFn: () => get<Paged<AssetAlert>>("/asset-alerts", { ...f, customer: f.customer || null, asset: f.asset || null }), placeholderData: (p) => p, refetchInterval: 60_000 });
  const { data: sum } = useQuery({ queryKey: ["asset-alerts", "summary"], queryFn: () => get<AlertSummary>("/asset-alerts/summary") });
  const { data: customers } = useQuery({ queryKey: ["customers"], queryFn: () => get<Customer[]>("/customers") });
  const { data: assets } = useQuery({ queryKey: ["assets", Number(f.customer)], queryFn: () => get<Asset[]>("/assets", { customer_id: f.customer }), enabled: !!f.customer });
  const handle = (ids: number[], change: object) => run("status", () => api("POST", "/asset-alerts/update", { ids, ...change }), t("Alert saved")).then((ok) => { if (ok) setPicked([]); });
  const all = data?.items.map((a) => a.id) ?? [];
  const columns: Column<AssetAlert>[] = [
    ...(manage ? [{ key: "b", head: "", cell: (a: AssetAlert) => <input type="checkbox" aria-label={t("Select {0}", a.title)} className="size-4 accent-[#12e2f5]" checked={picked.includes(a.id)} onChange={(e) => setPicked(e.target.checked ? [...picked, a.id] : picked.filter((i) => i !== a.id))} /> }] : []),
    { key: "t", head: t("Threat"), className: "max-w-72", cell: (a) => <><TextLink href={a.path} className="font-medium break-words">{a.title}</TextLink><div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-dim">{human(a.type)}{a.is_kev && <Badge color="var(--color-critical)">KEV</Badge>}{a.detail.exploit && <Badge color="var(--color-high)">{tx("Exploit available")}</Badge>}</div></> },
    { key: "s", head: t("Severity"), cell: (a) => <><SeverityBadge value={a.severity} />{!!a.detail.cvss && <div className="mt-0.5 text-xs whitespace-nowrap text-dim">CVSS {dec(a.detail.cvss)}{a.detail.epss != null && <>, EPSS {pct(a.detail.epss)}</>}</div>}</> },
    { key: "a", head: t("Asset"), cell: (a) => <><span className="font-medium">{a.asset ?? t("The customer itself")}</span>{a.asset && <div className="text-xs text-dim">{[a.model, a.version].filter(Boolean).join(", ")}</div>}<div className="text-xs text-soft">{a.customer}</div></> },
    { key: "r", head: t("Why"), className: "min-w-64", cell: (a) => <><StateBadge value={a.state} /><p className="mt-1 text-soft">{reason(a)}</p>{!!a.detail.fixed?.length && <p className="text-xs text-healthy">{tx("Fixed in {0}", a.detail.fixed.join(", "))}</p>}</> },
    { key: "d", head: t("Published"), cell: (a) => <span className="whitespace-nowrap">{day(a.observed_at)}<div className="text-xs text-dim">{tx("Alert {0}", ago(a.created_at))}</div></span> },
    { key: "o", head: t("Handling"), cell: (a) => <span className="block whitespace-nowrap">{STATUS[a.status]}{a.resolution && <span className="text-dim"> ({RESOLUTION[a.resolution]})</span>}
      <div className="text-xs text-dim">{a.auto_closed ? tx("No longer matches") : a.assignee ?? tx("Not assigned")}</div>
      {a.status !== "resolved" && a.due_at && <div className={a.overdue ? "text-xs font-medium text-critical" : "text-xs text-dim"}>{a.overdue ? tx("Overdue since {0}", day(a.due_at)) : tx("Due {0}", day(a.due_at))}</div>}</span> },
    { key: "x", head: "", cell: (a) => <Button size="icon" variant="ghost" title={t("Handle alert")} aria-label={t("Handle {0}", a.title)} onClick={() => setOpen(a.id)}><ClipboardList className="size-4" /></Button> },
  ];
  return (
    <>
      <PageHeader title={t("Asset Alerts")} description={t("Vulnerabilities, campaigns, threat actors and attacks that concern the assets of your customers.")} />
      <div className="mb-3 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label={t("Active alerts")} value={num(sum?.active)} note={tx("{0} new", num(sum?.open))} />
        <Stat label={t("Critical")} value={<span className={sum?.critical ? "text-critical" : ""}>{num(sum?.critical)}</span>} />
        <Stat label={t("Exploited (KEV)")} value={<span className={sum?.kev ? "text-critical" : ""}>{num(sum?.kev)}</span>} note={tx("Attackers already use these")} />
        <Stat label={t("Overdue")} value={<span className={sum?.overdue ? "text-critical" : ""}>{num(sum?.overdue)}</span>} note={tx("{0} assigned to me", num(sum?.mine))} />
      </div>
      <section className="panel p-3">
        <div className="filters mb-2 flex flex-wrap items-center gap-2">
          <Select aria-label={t("Customer")} value={f.customer} onChange={(e) => set({ customer: e.target.value, asset: "" })}><option value="">{tx("All customers")}</option>{customers?.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</Select>
          {f.customer && <Select aria-label={t("Asset")} value={f.asset} onChange={(e) => set({ asset: e.target.value })}><option value="">{tx("All assets")}</option>{assets?.map((a) => <option key={a.id} value={a.id}>{a.name} {a.version}</option>)}</Select>}
          <Select aria-label={t("Threat type")} value={f.kind} onChange={(e) => set({ kind: e.target.value })}><option value="">{tx("All threats")}</option>{KINDS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>
          <Select aria-label={t("Severity")} value={f.severity} onChange={(e) => set({ severity: e.target.value })}><option value="">{tx("Any severity")}</option>{["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{human(s)}</option>)}</Select>
          <Select aria-label={t("Certainty")} value={f.state} onChange={(e) => set({ state: e.target.value })}><option value="certain">{tx("Affected")}</option><option value="check">{tx("Needs check")}</option></Select>
          <Select aria-label={t("Status")} value={f.status} onChange={(e) => set({ status: e.target.value })}><option value="active">{tx("Not resolved")}</option>{Object.entries(STATUS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>
          <Select aria-label={t("Person in charge")} value={f.assigned} onChange={(e) => set({ assigned: e.target.value })}><option value="">{tx("Any person")}</option><option value="me">{tx("Assigned to me")}</option><option value="none">{tx("Not assigned")}</option>{people?.map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}</Select>
          <Select aria-label={t("Deadline")} value={f.due} onChange={(e) => set({ due: e.target.value })}><option value="">{tx("Any deadline")}</option><option value="overdue">{tx("Overdue")}</option><option value="week">{tx("Due within 7 days")}</option></Select>
          <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" className="size-4 accent-[#12e2f5]" checked={f.kev} onChange={(e) => set({ kev: e.target.checked ? "1" : "" })} />{tx("Exploited only")}</label>
          <form className="min-w-40 flex-1" onSubmit={(e) => { e.preventDefault(); set({ q: q.trim() }); }}><Input value={q} placeholder={t("Search a CVE or name")} aria-label={t("Search a CVE or name")} onChange={(e) => setQ(e.target.value)} onBlur={() => { if (q.trim() !== f.q) set({ q: q.trim() }); }} /></form>
        </div>
        {manage && all.length > 0 && <div className="mb-1 flex flex-wrap items-center gap-2 px-2.5 text-[13px]">
          <label className="flex items-center gap-2 text-soft"><input type="checkbox" className="size-4 accent-[#12e2f5]" checked={picked.length === all.length} onChange={(e) => setPicked(e.target.checked ? all : [])} />{tx("Select this page")}</label>
          {picked.length > 0 && <><span className="text-dim">{tx("{0} selected", num(picked.length))}</span><Button busy={busy === "status"} onClick={() => void handle(picked, { status: "acknowledged" })}>{tx("Acknowledge")}</Button><Button busy={busy === "status"} onClick={() => void handle(picked, { status: "resolved", resolution: "fixed" })}>{tx("Mark as fixed")}</Button>
            <Select aria-label={t("Assign to")} value="" disabled={!!busy} onChange={(e) => { if (e.target.value) void handle(picked, { assigned_to: Number(e.target.value) }); }}><option value="">{tx("Assign to")}</option>{people?.map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}<option value="0">{tx("Nobody")}</option></Select></>}
        </div>}
        {error ? <ErrorNote error={error} /> : !data ? <Loading /> : !data.items.length ? <Empty title={t("No alerts")}>{customers && !customers.length ? <TextLink href="/assets">{tx("Add a customer and its assets first.")}</TextLink> : tx("Nothing matches these filters.")}</Empty> : <>
          <DataTable rows={data.items} rowKey={(a) => a.id} columns={columns} />
          <Pager page={f.page} size={data.size} total={data.total} onPage={(page) => { const p = new URLSearchParams(params); p.set("page", String(page)); setPicked([]); router.replace(`/assets/alerts?${p}`, { scroll: false }); }} /></>}
      </section>
      {open !== null && <AlertDialog id={open} manage={manage} onClose={() => setOpen(null)} />}
    </>
  );
}
export default function Page() { return <Gate perm="assets.read"><View /></Gate>; }
