"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { get } from "@/lib/api";
import { dec, ago, dateTime, num } from "@/lib/format";
import type { Page, Performance, UsageRow } from "@/lib/types";
import { DataTable, Empty, ErrorNote, Loading, Pager, Panel, Stat, StatusBadge } from "../ui";
import { toQuery, USAGE_START, UsageFilters } from "./usage-filters";

const ms = (v: number | null) => (v === null ? "—" : v >= 10000 ? `${dec(v / 1000)} s` : `${num(v)} ms`);

export function PerformanceTab() {
  const [f, setF] = useState(USAGE_START);
  const { data: d, error } = useQuery({ queryKey: ["ai-perf", f], queryFn: () => get<Performance>("/ai/performance", toQuery(f)), placeholderData: (p) => p });
  return (
    <div className="space-y-3">
      <UsageFilters value={f} onChange={setF} />
      {error ? <ErrorNote error={error} /> : !d ? <Loading /> : (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 2xl:grid-cols-6"><Stat label={t("Average response time")} value={ms(d.avg_ms)} /><Stat label={t("P50 latency")} value={ms(d.p50_ms)} /><Stat label={t("P95 latency")} value={ms(d.p95_ms)} /><Stat label={t("Successful requests")} value={num(d.success)} note={d.success_rate === null ? undefined : t("{0}% of attempts", d.success_rate)} /><Stat label={t("Failed requests")} value={num(d.failed)} note={d.blocked ? t("{0} more blocked by limits", num(d.blocked)) : undefined} /><Stat label={t("Timeouts")} value={num(d.timeout)} /></div>
          <Panel title={t("By model")}>{!d.models.length ? <Empty title={t("No AI requests in this range")} /> : <DataTable rows={d.models} rowKey={(m) => m.provider + m.model} columns={[{ key: "m", head: t("Model"), cell: (m) => <>{m.model}<div className="text-xs text-dim">{m.provider}</div></> }, { key: "r", head: t("Requests"), right: true, cell: (m) => num(m.requests) }, { key: "s", head: t("Success"), right: true, cell: (m) => (m.success_rate === null ? "—" : `${m.success_rate}%`) }, { key: "a", head: t("Average"), right: true, cell: (m) => ms(m.avg_ms) }, { key: "5", head: "P50", right: true, cell: (m) => ms(m.p50_ms) }, { key: "9", head: "P95", right: true, cell: (m) => ms(m.p95_ms) }, { key: "t", head: t("Timeouts"), right: true, cell: (m) => num(m.timeout) }]} />}</Panel>
          <div className="grid gap-3 lg:grid-cols-3">
            <Panel title={t("Provider availability")}>{!d.providers.length ? <Empty title={t("No providers")} /> : <DataTable rows={d.providers} rowKey={(p) => p.id} columns={[{ key: "n", head: t("Provider"), cell: (p) => p.name }, { key: "s", head: t("Status"), cell: (p) => <StatusBadge value={p.status} /> }, { key: "c", head: t("Checked"), cell: (p) => ago(p.last_check_at) }]} />}</Panel>
            <Panel title={t("Model availability")}>{!d.model_availability.length ? <Empty title={t("No models")} /> : <DataTable rows={d.model_availability} rowKey={(m) => m.provider + m.model} columns={[{ key: "n", head: t("Model"), className: "break-all", cell: (m) => m.model }, { key: "s", head: t("Status"), cell: (m) => <StatusBadge value={m.available ? "healthy" : "missing"} label={m.available ? t("Available") : t("Not listed")} /> }, { key: "c", head: t("Last seen"), cell: (m) => ago(m.last_seen_at) }]} />}</Panel>
            <Panel title={t("Error distribution")}>{!d.errors.length ? <Empty title={t("No errors in this range")} /> : <DataTable rows={d.errors} rowKey={(e) => e.error} columns={[{ key: "e", head: t("Error"), className: "break-words", cell: (e) => ts(e.error) }, { key: "n", head: t("Count"), right: true, cell: (e) => num(e.count) }]} />}</Panel>
          </div>
        </>
      )}
    </div>
  );
}

export function AiAudit() {
  const [f, setF] = useState(USAGE_START);
  const [page, setPage] = useState(1);
  const { data, error } = useQuery({ queryKey: ["ai-audit", f, page], queryFn: () => get<Page<UsageRow>>("/ai/audit", { ...toQuery(f), page }), placeholderData: (p) => p });
  return (
    <div className="space-y-3">
      <UsageFilters value={f} onChange={(v) => { setF(v); setPage(1); }} />
      <Panel title={t("AI audit log")} action={<span className="text-xs text-dim">{tx("Prompts and answers are visible only to the user who wrote them.")}</span>}>
        {error ? <ErrorNote error={error} /> : !data ? <Loading /> : !data.total ? <Empty title={t("No AI requests in this range")} /> : <>
          <DataTable rows={data.items} rowKey={(u) => u.id} columns={[{ key: "t", head: t("Time"), className: "whitespace-nowrap", cell: (u) => dateTime(u.created_at) }, { key: "u", head: t("User"), cell: (u) => u.username || t("System") }, { key: "f", head: t("Feature"), cell: (u) => ts(u.feature_label) }, { key: "p", head: t("Provider"), cell: (u) => u.provider }, { key: "m", head: t("Model"), className: "break-all", cell: (u) => u.model }, { key: "r", head: t("Request ID"), cell: (u) => <code className="font-mono text-[11px] break-all">{u.request_id}</code> }, { key: "k", head: t("Tokens"), right: true, cell: (u) => num(u.total_tokens) }, { key: "l", head: t("Latency"), right: true, cell: (u) => ms(u.latency_ms) }, { key: "s", head: t("Status"), cell: (u) => <StatusBadge value={u.status} /> }, { key: "e", head: t("Error"), className: "max-w-72 break-words", cell: (u) => u.error ?? "—" }]} />
          <Pager page={page} size={data.size} total={data.total} onPage={setPage} /></>}
      </Panel>
    </div>
  );
}
