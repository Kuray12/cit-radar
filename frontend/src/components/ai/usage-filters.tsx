"use client";

import { ts, t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { get, type Query } from "@/lib/api";
import { human } from "@/lib/format";
import { Input, Select } from "../ui";

export type UsageQuery = { range: string; start: string; end: string; provider: string; model: string; username: string; feature: string; status: string };
export const USAGE_START: UsageQuery = { range: "7d", start: "", end: "", provider: "", model: "", username: "", feature: "", status: "" };
export const toQuery = (f: UsageQuery): Query => {
  const { range, start, end, ...rest } = f;
  if (range !== "custom") return { range, ...rest };
  return start && end && start <= end ? { start: `${start}T00:00:00Z`, end: `${end}T23:59:59Z`, ...rest } : { range: "7d", ...rest };
};

export function UsageFilters({ value: f, onChange }: { value: UsageQuery; onChange: (v: UsageQuery) => void }) {
  const { data } = useQuery({ queryKey: ["ai-usage", "filters"], queryFn: () => get<{ providers: string[]; models: string[]; users: string[]; features: { key: string; label: string }[] }>("/ai/usage/filters") });
  const pick = (k: keyof UsageQuery, label: string, options: [string, string][]) => <Select aria-label={label} className="max-w-48" value={f[k]} onChange={(e) => onChange({ ...f, [k]: e.target.value })}><option value="">{label}</option>{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select>;
  const same = (v?: string[]) => (v ?? []).map((x) => [x, x] as [string, string]);
  return (
    <div className="filters flex flex-wrap items-center gap-2">
      <Select aria-label={t("Time range")} value={f.range} onChange={(e) => onChange({ ...f, range: e.target.value })}><option value="today">{tx("Today")}</option><option value="7d">{tx("Last 7 days")}</option><option value="30d">{tx("Last 30 days")}</option><option value="90d">{tx("Last 90 days")}</option><option value="custom">{tx("Custom range")}</option></Select>
      {f.range === "custom" && <><Input type="date" aria-label={t("From")} className="w-36" max={f.end} value={f.start} onChange={(e) => onChange({ ...f, start: e.target.value })} /><Input type="date" aria-label={t("To")} className="w-36" min={f.start} value={f.end} onChange={(e) => onChange({ ...f, end: e.target.value })} /></>}
      {pick("provider", t("Any provider"), same(data?.providers))}{pick("model", t("Any model"), same(data?.models))}{pick("username", t("Any user"), same(data?.users))}{pick("feature", t("Any feature"), (data?.features ?? []).map((x) => [x.key, ts(x.label)]))}{pick("status", t("Any status"), ["success", "failed", "timeout", "blocked"].map((s) => [s, human(s)]))}
    </div>
  );
}
