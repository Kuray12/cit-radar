"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { Download, RotateCcw, Search } from "lucide-react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { get, url, type Query } from "@/lib/api";
import { compact, dateTime, day, human, num } from "@/lib/format";
import type { IntelItem, Page } from "@/lib/types";
import { AXIS, TOOLTIP } from "../dashboard/trends";
import { useMe } from "../shell/me";
import { buttonClass, Button, DataTable, Empty, ErrorNote, Input, Loading, PageHeader, Pager, Panel, Select, Skeleton } from "../ui";
import { MODULES } from "./modules";

type Facets = Record<string, { value: string; count: number }[]>;
const DAYS: [string, string][] = [["1", t("Last 24 hours")], ["7", t("Last 7 days")], ["30", t("Last 30 days")], ["90", t("Last 90 days")], ["365", t("Last year")]];

function History({ module }: { module: string }) {
  const [days, setDays] = useState(30);
  const { data } = useQuery({ queryKey: ["timeline", module, days], queryFn: () => get<{ t: string; v: number }[]>(`/intel/${module}/timeline`, { days }) });
  return (
    <Panel title={t("History")} action={<Select aria-label={t("History range")} value={days} onChange={(e) => setDays(Number(e.target.value))}>{[7, 30, 90, 365].map((d) => <option key={d} value={d}>{tx("{0} days", d)}</option>)}</Select>} className="mb-3" bodyClass="h-36 flex-none">
      {!data ? <Skeleton className="h-full" /> : (
        <ResponsiveContainer width="100%" height="100%" minWidth={0}>
          <BarChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: -14 }}>
            <XAxis dataKey="t" {...AXIS} minTickGap={40} tickFormatter={(v: string) => day(v).slice(0, 6)} />
            <YAxis {...AXIS} axisLine={false} allowDecimals={false} tickFormatter={compact} width={52} />
            <Tooltip {...TOOLTIP} cursor={{ fill: "#1e96ff18" }} labelFormatter={(v) => t("From {0}", dateTime(String(v)))} formatter={(v) => [num(Number(v)), t("Records")]} />
            <Bar dataKey="v" fill="var(--color-blue)" radius={[2, 2, 0, 0]} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      )}
    </Panel>
  );
}

/** List page of one intelligence module. All state is in the address, so a view can be shared. */
export function ModuleList({ module, embedded }: { module: string; embedded?: boolean }) {
  const spec = MODULES[module];
  if (!spec) throw new Error(t("Unknown module {0}", module));
  const { can } = useMe();
  const router = useRouter();
  const path = usePathname();
  const params = useSearchParams();
  const page = Number(params.get("page") ?? 1) || 1;
  const sort = { by: params.get("sort") ?? spec.sort, dir: params.get("dir") === "asc" ? "asc" : "desc" } as const;
  const [q, setQ] = useState(params.get("q") ?? "");

  const update = (changes: Record<string, string | null>, keepPage = false) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) if (v) next.set(k, v); else next.delete(k);
    if (!keepPage) next.delete("page");
    router.replace(`${path}?${next}`, { scroll: false });
  };
  useEffect(() => {
    if (q === (params.get("q") ?? "")) return;
    const t = setTimeout(() => update({ q }), 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only typing starts the delayed search
  }, [q]);

  const query: Query = { page, size: 25, sort: sort.by, dir: sort.dir, q: params.get("q"), days: params.get("days") };
  for (const f of spec.filters) query[f.key] = params.get(f.key);
  const { data, error, refetch, isFetching } = useQuery({ queryKey: ["intel", module, query], queryFn: () => get<Page<IntelItem>>(`/intel/${module}`, query), placeholderData: (p, prev) => (prev?.queryKey[1] === module ? p : undefined) });
  const { data: facets } = useQuery({ queryKey: ["facets", module], queryFn: () => get<Facets>(`/intel/${module}/facets`), staleTime: 300_000 });
  const filtered = !!params.get("q") || !!params.get("days") || spec.filters.some((f) => params.get(f.key));
  const csv = can("intel.export") && <a href={url(`/intel/${module}/export.csv`, { ...query, page: null, size: null })} className={buttonClass()} download><Download className="size-4" aria-hidden />{tx("Export CSV")}</a>;

  return (
    <>
      {embedded ? <div className="mb-3 flex flex-wrap items-center justify-between gap-2"><p className="text-[13px] text-soft">{spec.description}</p>{csv}</div> : <PageHeader title={spec.title} description={spec.description} actions={csv} />}
      <History module={module} />
      <section className="panel p-3" aria-busy={isFetching}>
        <div className="filters mb-2 flex flex-wrap items-center gap-2">
          <div className="relative min-w-52 flex-1">
            <Search className="absolute top-2 left-2.5 size-4 text-dim" aria-hidden />
            <Input type="search" aria-label={t("Search {0}", spec.title)} placeholder={t("Search")} className="pl-8" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <Select aria-label={t("Period")} value={params.get("days") ?? ""} onChange={(e) => update({ days: e.target.value })}><option value="">{tx("Any time")}</option>{DAYS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>
          {spec.filters.map((f) => f.input ? (
            <Input key={f.key} aria-label={f.label} placeholder={f.label} className="w-32" defaultValue={params.get(f.key) ?? ""} onBlur={(e) => update({ [f.key]: e.target.value })} onKeyDown={(e) => { if (e.key === "Enter") update({ [f.key]: e.currentTarget.value }); }} />
          ) : (
            <Select key={f.key} aria-label={f.label} className="max-w-44" value={params.get(f.key) ?? ""} onChange={(e) => update({ [f.key]: e.target.value })}>
              <option value="">{f.label}</option>
              {(f.options ?? (facets?.[f.key] ?? []).map((o) => [o.value, `${/^[A-Z]{2}$/.test(o.value) ? o.value : human(o.value)} (${num(o.count)})`] as [string, string])).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </Select>
          ))}
          {filtered && <Button variant="ghost" onClick={() => { setQ(""); router.replace(params.get("tab") ? `${path}?tab=${params.get("tab")}` : path, { scroll: false }); }}><RotateCcw className="size-4" aria-hidden />{tx("Reset")}</Button>}
        </div>
        {error ? <ErrorNote error={error} retry={() => void refetch()} /> : !data ? <Loading rows={10} /> : !data.items.length ? (
          filtered ? <Empty title={t("No records match these filters")} /> : <Empty title={t("No records collected yet")}>{spec.empty}</Empty>
        ) : (
          <>
            <DataTable rows={data.items} columns={spec.columns} rowKey={(r) => r.id} sort={sort} onSort={(by) => update({ sort: by, dir: sort.by === by && sort.dir === "desc" ? "asc" : "desc" })} />
            <Pager page={page} size={data.size} total={data.total} onPage={(p) => update({ page: String(p) }, true)} />
          </>
        )}
      </section>
    </>
  );
}
