"use client";

import { useQuery } from "@tanstack/react-query";
import { ArrowDownRight, ArrowUpRight, Gauge } from "lucide-react";
import { get } from "@/lib/api";
import { day, dec, human, num, SEV } from "@/lib/format";
import { t, tx } from "@/lib/i18n";
import type { Customer, CustomerRisk } from "@/lib/types";
import { Loading, Panel } from "../ui";

type Risk = NonNullable<Customer["risk"]>;
const Change = ({ value }: { value: number }) => (value === 0 ? null : (
  <span className={value > 0 ? "inline-flex items-center text-critical" : "inline-flex items-center text-healthy"}>{value > 0 ? <ArrowUpRight className="size-3.5" aria-hidden /> : <ArrowDownRight className="size-3.5" aria-hidden />}{value > 0 ? "+" : "−"}{num(Math.abs(value))}</span>
));

export function ScoreBadge({ risk }: { risk: Risk }) {
  return (
    <span className="shrink-0 text-right" title={t("Risk score from 0 to 100. Lower is better.")}>
      <span className="block text-2xl leading-none font-semibold tabular-nums" style={{ color: SEV[risk.level] }}>{num(risk.score)}</span>
      <span className="mt-1 block text-xs text-dim">{risk.change ? <Change value={risk.change} /> : tx("Risk score")}</span>
    </span>
  );
}

/** Daily score. The scale is fixed from 0 to 100, so a small change does not look like a large one. */
function Trend({ points }: { points: CustomerRisk["history"] }) {
  const W = 600, H = 150, start = Date.parse(points[0]!.day), span = Math.max(Date.parse(points.at(-1)!.day) - start, 1);
  const xy = points.map((p) => [36 + ((Date.parse(p.day) - start) / span) * (W - 46), 10 + (1 - p.score / 100) * (H - 34)] as const);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label={t("Risk score from {0} on {1} to {2} on {3}", points[0]!.score, day(points[0]!.day), points.at(-1)!.score, day(points.at(-1)!.day))}>
      {[0, 25, 50, 75, 100].map((v) => { const y = 10 + (1 - v / 100) * (H - 34); return <g key={v}><line x1="36" x2={W - 10} y1={y} y2={y} stroke="var(--color-line)" /><text x="28" y={y + 4} textAnchor="end" fontSize="11" fill="var(--color-dim)">{v}</text></g>; })}
      <path d={xy.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join("")} fill="none" stroke="var(--color-cyan)" strokeWidth="2.5" strokeLinejoin="round" />
      {xy.map(([x, y], i) => <circle key={points[i]!.day} cx={x} cy={y} r={points.length > 40 ? 1.5 : 3.5} fill="var(--color-cyan)"><title>{`${day(points[i]!.day)}: ${points[i]!.score}`}</title></circle>)}
      <text x="36" y={H - 4} fontSize="11" fill="var(--color-dim)">{day(points[0]!.day)}</text><text x={W - 10} y={H - 4} textAnchor="end" fontSize="11" fill="var(--color-dim)">{day(points.at(-1)!.day)}</text>
    </svg>
  );
}

export function RiskPanel({ customer }: { customer: Customer }) {
  const { data } = useQuery({ queryKey: ["customers", customer.id, "risk"], queryFn: () => get<CustomerRisk>(`/customers/${customer.id}/risk`) });
  const w = data?.work;
  return (
    <Panel title={t("Risk score")} icon={<Gauge className="size-5 text-cyan" aria-hidden />} className="mb-4">
      {!data ? <Loading rows={3} /> : data.score === null || !data.level ? null : (
        <div className="grid gap-x-8 gap-y-5 lg:grid-cols-[15rem_1fr_1fr]">
          <div>
            <p className="flex items-baseline gap-2"><span className="text-5xl leading-none font-semibold tabular-nums" style={{ color: SEV[data.level] }}>{num(data.score)}</span><span className="text-sm text-soft">{tx("of 100")}</span></p>
            <p className="mt-2 text-sm font-medium" style={{ color: SEV[data.level] }}>{human(data.level)}</p>
            {customer.risk?.change != null && <p className="mt-1 text-[13px] text-soft"><Change value={customer.risk.change} /> {customer.risk.change ? tx("since {0}", day(customer.risk.since)) : tx("Unchanged since {0}", day(customer.risk.since))}</p>}
            {w && <dl className="mt-4 space-y-1 text-[13px]">{[[t("Overdue alerts"), num(w.overdue), w.overdue > 0], [t("Assigned alerts"), `${num(w.assigned)} / ${num(w.active)}`, false], [t("Resolved in 90 days"), num(w.resolved_90d), false], [t("Median days to resolve"), w.median_days === null ? "—" : dec(w.median_days), false]].map(([k, v, bad]) => <div key={String(k)} className="flex justify-between gap-3"><dt className="text-soft">{k}</dt><dd className={bad ? "font-medium text-critical" : "font-medium"}>{v}</dd></div>)}</dl>}
          </div>
          <div className="min-w-0"><h3 className="mb-2 text-[13px] text-soft">{tx("Trend")}</h3>{data.history.length > 1 ? <Trend points={data.history} /> : <p className="text-[13px] text-dim">{tx("One value is kept per day. The trend appears from tomorrow.")}</p>}</div>
          <div className="min-w-0"><h3 className="mb-2 text-[13px] text-soft">{tx("Score per asset")}</h3>
            <ul className="space-y-2 text-[13px]">{data.assets.slice(0, 6).map((a) => <li key={a.id}><span className="flex justify-between gap-3"><span className="truncate">{a.name}</span><span className="font-medium tabular-nums">{num(a.score)}</span></span><span className="mt-1 block h-1.5 rounded-full bg-line/60" aria-hidden><span className="block h-full rounded-full" style={{ width: `${a.score}%`, background: SEV[a.level] }} /></span></li>)}</ul>
          </div>
          <p className="text-xs text-dim lg:col-span-3">{tx("Lower is better. Each vulnerability counts once: exploited, then public exploit, then severity. The riskiest asset weighs 70 percent. Accepted risks still count.")}</p>
        </div>
      )}
    </Panel>
  );
}
