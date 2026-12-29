"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { TrendingUp } from "lucide-react";
import { useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { get } from "@/lib/api";
import { clock, cn, compact, dateTime, day, num } from "@/lib/format";
import type { TrendPoint } from "@/lib/types";
import { Empty, ErrorNote, Skeleton } from "../ui";
import { SERIES } from "./charts";
import { rangeQuery, type Range } from "./view";

export const TOOLTIP = {
  contentStyle: { background: "#071a2b", border: "1px solid #1b4c69", borderRadius: 6, fontSize: 12 }, labelStyle: { color: "#a9c3d6" }, itemStyle: { padding: 0 },
  cursor: { stroke: "#1b4c69" },
} as const;
export const AXIS = { stroke: "#1b4c69", tick: { fill: "#c5d8e6", fontSize: 11.5 }, tickLine: false } as const;
const WINDOWS = ["1h", "6h", "24h", "7d", "30d"] as const;

export function Trends({ range }: { range: Range }) {
  const [win, setWin] = useState<(typeof WINDOWS)[number] | "custom">(range.window);
  const [hidden, setHidden] = useState<string[]>([]);
  const query = win === "custom" ? rangeQuery(range) : { window: win };
  const { data, error, refetch } = useQuery({
    queryKey: ["trends", query], placeholderData: (p) => p,
    queryFn: () => get<{ points: TrendPoint[]; totals: Record<string, number>; bucket_seconds: number }>("/dashboard/trends", query),
  });
  const long = win === "7d" || win === "30d" || win === "custom";
  const empty = data && Object.values(data.totals).every((v) => v === 0);
  return (
    <section className="panel flex h-[296px] min-w-0 flex-col px-3.5 pt-2.5 pb-2">
      <header className="flex flex-wrap items-center justify-between gap-y-2 gap-2">
        <h2 className="flex items-center gap-2 text-[16px] font-medium whitespace-nowrap"><TrendingUp className="size-6 text-cyan" aria-hidden />{tx("Threat Trends")}</h2>
        <div role="group" aria-label={t("Time range")} className="flex gap-1">
          {WINDOWS.map((w) => (
            <button key={w} type="button" aria-pressed={w === win} onClick={() => setWin(w)} className={cn("h-6 rounded-[5px] border px-2 text-[12.5px]", w === win ? "border-teal/60 bg-teal/35 font-semibold text-white" : "border-line-2 text-soft hover:text-ink")}>{w}</button>
          ))}
        </div>
      </header>
      <div className="mt-2 min-h-0 flex-1">
        {error ? <ErrorNote error={error} retry={() => void refetch()} /> : !data ? <Skeleton className="h-full" /> : empty ? <Empty title={t("No activity recorded in this window")} /> : (
          <ResponsiveContainer width="100%" height="100%" minWidth={0}>
            <AreaChart data={data.points} margin={{ top: 6, right: 6, bottom: 0, left: -14 }}>
              <defs>{SERIES.map((s) => <linearGradient key={s.key} id={`t-${s.key}`} x1="0" y1="0" x2="0" y2="1"><stop stopColor={s.color} stopOpacity={0.28} /><stop offset="1" stopColor={s.color} stopOpacity={0} /></linearGradient>)}</defs>
              <CartesianGrid stroke="#12354c" strokeDasharray="2 3" />
              <XAxis dataKey="t" {...AXIS} minTickGap={34} tickFormatter={(v: string) => (long ? day(v).slice(0, 6) : clock(v))} />
              <YAxis {...AXIS} axisLine={false} allowDecimals={false} tickFormatter={compact} width={52} />
              <Tooltip {...TOOLTIP} labelFormatter={(v) => t("From {0}", dateTime(String(v)))} formatter={(v) => num(Number(v))} />
              {SERIES.filter((s) => !hidden.includes(s.key)).map((s) => <Area key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2} fill={`url(#t-${s.key})`} isAnimationActive={false} />)}
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
      <div className="flex flex-wrap justify-center gap-x-4 gap-y-1 pt-1 text-[12px]">
        {SERIES.map((s) => (
          <button key={s.key} type="button" aria-pressed={!hidden.includes(s.key)} onClick={() => setHidden((h) => (h.includes(s.key) ? h.filter((x) => x !== s.key) : [...h, s.key]))} className={cn("flex items-center gap-1.5", hidden.includes(s.key) && "opacity-40")}>
            <span className="size-2.5 rounded-full" style={{ background: s.color }} />{s.label}
          </button>
        ))}
      </div>
    </section>
  );
}
