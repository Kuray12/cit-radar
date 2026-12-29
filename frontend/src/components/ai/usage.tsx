"use client";

import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { useState } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { get, url } from "@/lib/api";
import { clock, compact, dateTime, day, money, num } from "@/lib/format";
import type { Page, UsageGroup, UsagePeriod, UsageRow, UsageSummary } from "@/lib/types";
import { AXIS, TOOLTIP } from "../dashboard/trends";
import { buttonClass, Badge, DataTable, Empty, ErrorNote, Loading, Pager, Panel, Stat, StatusBadge } from "../ui";
import { Limits } from "./limits";
import { billingLabel } from "./shared";
import { toQuery, USAGE_START, UsageFilters } from "./usage-filters";

const IN = "var(--color-blue)", OUT = "var(--color-teal)";
const Legend = () => <p className="flex gap-4 text-xs text-soft"><span className="flex items-center gap-1.5"><span className="size-2.5 rounded-full" style={{ background: IN }} />Input</span><span className="flex items-center gap-1.5"><span className="size-2.5 rounded-full" style={{ background: OUT }} />Output</span></p>;

function Periods({ title, data, currency, month }: { title: string; data: UsagePeriod[]; currency: string; month?: boolean }) {
  return (
    <Panel title={title} bodyClass="h-48 flex-none">
      {!data.length ? <Empty title="No usage recorded" /> : (
        <ResponsiveContainer width="100%" height="100%" minWidth={0}><BarChart data={data} margin={{ left: -10, right: 4, top: 4 }}><CartesianGrid stroke="#12354c" vertical={false} /><XAxis dataKey="t" {...AXIS} minTickGap={16} tickFormatter={(v: string) => (month ? day(v).slice(3) : day(v).slice(0, 6))} /><YAxis {...AXIS} axisLine={false} tickFormatter={compact} width={50} />
          <Tooltip {...TOOLTIP} cursor={{ fill: "#1e96ff18" }} labelFormatter={(v) => day(String(v))} formatter={(v, _n, item) => [`${num(Number(v))} tokens, ${money((item.payload as UsagePeriod).cost, currency)}`, "Usage"]} /><Bar dataKey="tokens" fill={IN} radius={[2, 2, 0, 0]} maxBarSize={38} isAnimationActive={false} /></BarChart></ResponsiveContainer>
      )}
    </Panel>
  );
}

function Breakdown({ title, rows, currency }: { title: string; rows: UsageGroup[]; currency: string }) {
  const top = Math.max(...rows.map((r) => r.total), 1);
  return (
    <Panel title={title}>
      {!rows.length ? <Empty title="No usage recorded" /> : (
        <ul className="space-y-3 text-[13px]">
          {rows.map((r) => (
            <li key={r.name + r.billing}>
              <div className="flex items-baseline justify-between gap-3"><span className="min-w-0 truncate" title={r.name}>{r.name}</span><span className="shrink-0 tabular-nums">{num(r.total)}</span></div>
              <div className="mt-1 flex h-1.5 overflow-hidden rounded-full bg-panel-2" aria-hidden><span style={{ width: `${(100 * r.input) / top}%`, background: IN }} /><span style={{ width: `${(100 * r.output) / top}%`, background: OUT }} /></div>
              <p className="mt-0.5 text-xs text-dim">{num(r.input)} in, {num(r.output)} out, {num(r.requests)} requests, {r.billing === "local" ? "local, no API charge" : money(r.cost, currency)}</p>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function UsageTable({ query, currency }: { query: ReturnType<typeof toQuery>; currency: string }) {
  const [page, setPage] = useState(1);
  const { data, error } = useQuery({ queryKey: ["ai-usage", "logs", query, page], queryFn: () => get<Page<UsageRow>>("/ai/usage/logs", { ...query, page }), placeholderData: (p) => p });
  return (
    <Panel title="Requests" action={<a className={buttonClass()} href={url("/ai/usage/export.csv", query)} download><Download className="size-4" aria-hidden />Export CSV</a>}>
      {error ? <ErrorNote error={error} /> : !data ? <Loading /> : !data.total ? <Empty title="No AI requests in this range" /> : <>
        <DataTable rows={data.items} rowKey={(u) => u.id} columns={[
          { key: "t", head: "Time", className: "whitespace-nowrap", cell: (u) => dateTime(u.created_at) }, { key: "u", head: "User", cell: (u) => u.username || "System" }, { key: "p", head: "Provider", cell: (u) => <>{u.provider}<div className="text-xs text-dim">{billingLabel(u.billing)}</div></> }, { key: "m", head: "Model", className: "break-all min-w-28", cell: (u) => u.model }, { key: "f", head: "Feature", cell: (u) => u.feature_label },
          { key: "r", head: "Request ID", cell: (u) => <code className="font-mono text-[11px]" title={u.request_id}>{u.request_id.slice(0, 13)}</code> }, { key: "i", head: "Input", right: true, cell: (u) => num(u.input_tokens) }, { key: "o", head: "Output", right: true, cell: (u) => num(u.output_tokens) },
          { key: "x", head: "Total", right: true, cell: (u) => <>{num(u.total_tokens)}{u.usage_source === "estimated" && <div><Badge color="var(--color-medium)">Estimated</Badge></div>}</> }, { key: "c", head: "Cost", right: true, cell: (u) => (u.billing === "local" ? "Local" : u.cost === null ? "No price set" : money(u.cost, currency)) }, { key: "s", head: "Status", cell: (u) => <StatusBadge value={u.status} /> }]} />
        <Pager page={page} size={data.size} total={data.total} onPage={setPage} /></>}
    </Panel>
  );
}

export function Usage() {
  const [f, setF] = useState(USAGE_START);
  const query = toQuery(f);
  const { data: d, error, refetch } = useQuery({ queryKey: ["ai-usage", "summary", query], queryFn: () => get<UsageSummary>("/ai/usage/summary", query), placeholderData: (p) => p, refetchInterval: 30_000 });
  return (
    <div className="space-y-3">
      <UsageFilters value={f} onChange={setF} />
      {error && <ErrorNote error={error} retry={() => void refetch()} />}
      {!d ? <Loading rows={10} /> : (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 2xl:grid-cols-6">
            <Stat label="Total Tokens Consumed" value={num(d.total_tokens)} note={d.local_tokens ? `${num(d.local_tokens)} on local models` : undefined} /><Stat label="Input Tokens" value={num(d.input_tokens)} /><Stat label="Output Tokens" value={num(d.output_tokens)} />
            <Stat label="Total AI Requests" value={num(d.requests)} note={`${num(d.reported_requests)} with provider-reported usage`} /><Stat label="Average Tokens per Request" value={num(d.avg_tokens)} /><Stat label="Estimated AI Cost" value={money(d.total_cost, d.currency)} note={d.total_cost === null ? "No billed requests" : `${money(d.input_cost, d.currency)} input, ${money(d.output_cost, d.currency)} output`} />
          </div>
          {(d.estimated_requests > 0 || d.unpriced_requests > 0) && <p className="text-[13px] text-medium">{d.estimated_requests > 0 && `${num(d.estimated_requests)} requests have estimated tokens because the provider reported none. `}{d.unpriced_requests > 0 && `${num(d.unpriced_requests)} external requests have no price, so the cost is incomplete. Set prices in Model Management.`}</p>}
          <Panel title="Token usage over time" action={<Legend />} bodyClass="h-64 flex-none">
            {!d.over_time.length ? <Empty title="No usage in this range" /> : (
              <ResponsiveContainer width="100%" height="100%" minWidth={0}><AreaChart data={d.over_time} margin={{ left: -8, right: 6, top: 6 }}><CartesianGrid stroke="#12354c" strokeDasharray="2 3" /><XAxis dataKey="t" {...AXIS} minTickGap={30} tickFormatter={(v: string) => (d.bucket === "hour" ? clock(v) : day(v).slice(0, 6))} /><YAxis {...AXIS} axisLine={false} tickFormatter={compact} width={52} />
                <Tooltip {...TOOLTIP} labelFormatter={(v) => (d.bucket === "hour" ? dateTime(String(v)) : day(String(v)))} formatter={(v) => num(Number(v))} /><Area dataKey="input" name="Input" stackId="a" stroke={IN} fill={IN} fillOpacity={0.35} isAnimationActive={false} dot={d.over_time.length < 3} /><Area dataKey="output" name="Output" stackId="a" stroke={OUT} fill={OUT} fillOpacity={0.35} isAnimationActive={false} dot={d.over_time.length < 3} /></AreaChart></ResponsiveContainer>
            )}
          </Panel>
          <div className="grid gap-3 lg:grid-cols-3"><Periods title="Daily consumption" data={d.daily} currency={d.currency} /><Periods title="Weekly consumption" data={d.weekly} currency={d.currency} /><Periods title="Monthly consumption" data={d.monthly} currency={d.currency} month /></div>
          <div className="grid gap-3 md:grid-cols-2 2xl:grid-cols-4"><Breakdown title="By provider" rows={d.by_provider} currency={d.currency} /><Breakdown title="By model" rows={d.by_model} currency={d.currency} /><Breakdown title="By user" rows={d.by_user} currency={d.currency} /><Breakdown title="By feature" rows={d.by_feature} currency={d.currency} /></div>
          <Limits />
          <UsageTable key={JSON.stringify(query)} query={query} currency={d.currency} />
        </>
      )}
    </div>
  );
}
