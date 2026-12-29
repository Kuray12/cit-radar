"use client";

import { t, tx } from "@/lib/i18n";
import { ArrowRight, X } from "lucide-react";
import Link from "next/link";
import { ago, cn, human, num, SEV } from "@/lib/format";
import type { MapData } from "@/lib/types";

/** One arrow on the map. Claims start at a ransomware group whose location is unknown, so they start outside any country. */
export interface Flow {
  key: string; kind: "claim" | "target"; from: string | null; fromLabel: string; to: string; toLabel: string; count: number;
  a: [number, number]; b: [number, number]; path?: string; items: { title: string; path: string; note: string; at?: string }[];
}
export const FLOW_COLOR = { claim: SEV.high, target: "#b98cff" } as const;
export const FLOW_LABEL = { claim: t("Ransomware claims"), target: t("Actor targeting") } as const;
const HUB_Y = 295;

export interface Hub { name: string; path: string; total: number; p: [number, number] }

export function layout(data: MapData | undefined, position: (code: string) => [number, number] | null): { flows: Flow[]; hubs: Hub[] } {
  const claims = data?.flows.claims ?? [];
  const groups = [...new Map(claims.map((c) => [c.group, c])).values()].sort((a, b) => b.group_total - a.group_total);
  const hubs = groups.map((g, i): Hub => ({ name: g.group, path: g.path, total: g.group_total, p: [290 + (470 / Math.max(groups.length - 1, 1)) * i, HUB_Y] }));
  const flows: Flow[] = [];
  for (const c of claims) {
    const hub = hubs.find((h) => h.name === c.group), b = position(c.to);
    if (hub && b) flows.push({ key: `c:${c.group}:${c.to}`, kind: "claim", from: null, fromLabel: c.group, to: c.to, toLabel: c.to_name, count: c.count, a: hub.p, b, path: c.path, items: c.items });
  }
  flows.sort((x, y) => y.count - x.count || x.fromLabel.localeCompare(y.fromLabel));
  for (const t of data?.flows.targeting ?? []) {
    const a = position(t.from), b = position(t.to);
    if (a && b) flows.push({ key: `t:${t.from}:${t.to}`, kind: "target", from: t.from, fromLabel: t.from_name, to: t.to, toLabel: t.to_name, count: t.count, a, b, items: t.items });
  }
  return { flows, hubs };
}

/** Curve that leaves room for its arrow head at the target. */
function curve({ a, b, kind }: Flow): { d: string; head: string } {
  const [dx, dy] = [b[0] - a[0], b[1] - a[1]], len = Math.hypot(dx, dy) || 1;
  const bend = (kind === "claim" ? 0.12 : 0.24) * len * (dx < 0 ? -1 : 1);
  const c: [number, number] = [(a[0] + b[0]) / 2 + (dy / len) * bend, (a[1] + b[1]) / 2 - (dx / len) * bend];
  const [ex, ey] = [b[0] - c[0], b[1] - c[1]], e = Math.hypot(ex, ey) || 1, [ux, uy] = [ex / e, ey / e];
  const tip = [b[0] - ux * 2.5, b[1] - uy * 2.5], base = [tip[0]! - ux * 6, tip[1]! - uy * 6];
  const f = (n: number) => n.toFixed(1);
  return {
    d: `M${f(a[0])} ${f(a[1])}Q${f(c[0])} ${f(c[1])} ${f(base[0]!)} ${f(base[1]!)}`,
    head: `M${f(tip[0]!)} ${f(tip[1]!)}L${f(base[0]! - uy * 2.6)} ${f(base[1]! + ux * 2.6)}L${f(base[0]! + uy * 2.6)} ${f(base[1]! - ux * 2.6)}Z`,
  };
}
export const touches = (f: Flow, code: string) => f.from === code || f.to === code;
const summary = (f: Flow) => (f.kind === "claim" ? t("{0} claims {1} victims in {2}", f.fromLabel, num(f.count), f.toLabel) : t("{0} actors with suspected origin {1} target {2}", num(f.count), f.fromLabel, f.toLabel));

export function FlowLayer({ flows, hubs, k, focus, active, onHover, onPick }: { flows: Flow[]; hubs: Hub[]; k: number; focus: string | null; active: string | null; onHover: (key: string | null) => void; onPick: (key: string) => void }) {
  const top = Math.max(...flows.map((f) => f.count), 1);
  const strong = (f: Flow) => (active ? f.key === active : focus ? touches(f, focus) : null);
  return (
    <g>
      {flows.map((f, i) => {
        const { d, head } = curve(f), color = FLOW_COLOR[f.kind], s = strong(f), w = (0.9 + 1.5 * Math.sqrt(f.count / top)) / Math.sqrt(k);
        return (
          <g key={f.key} opacity={s === null ? 0.9 : s ? 1 : 0.1} className="cursor-pointer transition-opacity" onMouseEnter={() => onHover(f.key)} onMouseLeave={() => onHover(null)} onClick={() => onPick(f.key)}>
            <title>{summary(f)}</title>
            <path d={d} fill="none" stroke={color} strokeWidth={w} strokeOpacity={0.7} strokeDasharray={f.kind === "target" ? `${3 / k} ${2.5 / k}` : undefined} />
            <path d={d} pathLength={100} fill="none" stroke="#fff" strokeOpacity={0.9} strokeWidth={w * 1.35} strokeLinecap="round" className="flow-pulse" style={{ animationDelay: `${-(i % 9) * 0.37}s` }} />
            <path d={head} fill={color} />
            <path d={d} fill="none" stroke="transparent" strokeWidth={9 / k} />
          </g>
        );
      })}
      {flows.some((f) => f.kind === "claim") && hubs.map((h) => (
        <g key={h.name} transform={`translate(${h.p[0]} ${h.p[1]})`} opacity={active && !flows.some((f) => f.key === active && f.fromLabel === h.name && f.kind === "claim") ? 0.35 : 1}>
          <title>{t("{0}: {1} located claims in this window. The location of the group is unknown.", h.name, num(h.total))}</title>
          <path d="M0 -3.6L3.6 0L0 3.6L-3.6 0Z" fill={FLOW_COLOR.claim} stroke="#fff" strokeWidth={0.5} />
          <text y={13} textAnchor="middle" fontSize={11.5} fill="#d5e6f2" stroke="#020b15" strokeWidth={2.4} paintOrder="stroke">{h.name.length > 14 ? `${h.name.slice(0, 13)}…` : h.name}</text>
        </g>
      ))}
    </g>
  );
}

const NOTE = {
  claim: t("Claimed on leak sites, not verified. The group's own location is unknown, so its arrow starts outside the map."),
  target: t("From MITRE ATT&CK and MISP Galaxy. The origin is suspected, not proven, and these arrows do not depend on the time range."),
} as const;

export function FlowPanel({ flows, active, onPick, onClose, located }: { flows: Flow[]; active: string | null; onPick: (key: string | null) => void; onClose: () => void; located: string }) {
  const one = flows.find((f) => f.key === active);
  return (
    <aside aria-label={t("Attack directions")} className="absolute inset-y-0 right-0 z-20 flex w-[310px] max-w-full flex-col border-l border-line-2 bg-[#04121ff2] p-3 text-[13px]">
      <div className="flex items-start justify-between gap-2">
        <h3 className="flex flex-wrap items-center gap-1.5 font-semibold">{one ? <>{one.fromLabel}<ArrowRight className="size-4" style={{ color: FLOW_COLOR[one.kind] }} aria-label="to" />{one.toLabel}</> : t("Attack directions")}</h3>
        <button type="button" onClick={onClose} aria-label={t("Close details")} className="p-1 text-soft hover:text-ink"><X className="size-4" /></button>
      </div>
      {one ? (
        <>
          <p className="mt-1 text-xs text-soft">{summary(one)}. {NOTE[one.kind]}</p>
          <ul className="mt-2 min-h-0 flex-1 space-y-1 overflow-y-auto border-t border-line pt-2">
            {one.items.map((x) => <li key={x.path}><Link href={x.path} className="block rounded px-1.5 py-1 hover:bg-panel-2"><span className="block truncate">{x.title}</span><span className="text-[11px] text-dim">{human(x.note)}{x.at && `, ${ago(x.at)}`}</span></Link></li>)}
          </ul>
          <div className="flex justify-between pt-2 text-xs"><button type="button" className="text-cyan hover:underline" onClick={() => onPick(null)}>{tx("All directions")}</button>{one.path && <Link href={one.path} className="text-cyan hover:underline">{tx("Open {0}", one.fromLabel)}</Link>}</div>
        </>
      ) : (
        <div className="mt-1 min-h-0 flex-1 space-y-2.5 overflow-y-auto">
          <p className="text-xs text-soft">{located}</p>
          {(["claim", "target"] as const).map((kind) => {
            const rows = flows.filter((f) => f.kind === kind);
            return (
              <section key={kind}>
                <h4 className="text-xs font-medium" style={{ color: FLOW_COLOR[kind] }}>{FLOW_LABEL[kind]}</h4>
                <p className="text-[11px] text-dim">{NOTE[kind]}</p>
                {rows.length ? <ul>{rows.map((f) => <FlowRow key={f.key} flow={f} onPick={onPick} />)}</ul> : <p className="py-1 text-xs text-soft">{tx("None shown for this time range.")}</p>}
              </section>
            );
          })}
        </div>
      )}
    </aside>
  );
}

export function FlowRow({ flow: f, onPick, className }: { flow: Flow; onPick: (key: string) => void; className?: string }) {
  return (
    <li className={className}>
      <button type="button" onClick={() => onPick(f.key)} className="flex w-full items-center gap-1.5 rounded px-1.5 py-1 text-left text-xs hover:bg-panel-2">
        <span className="truncate">{f.fromLabel}</span><ArrowRight className={cn("size-3.5 shrink-0")} style={{ color: FLOW_COLOR[f.kind] }} aria-label="to" /><span className="min-w-0 flex-1 truncate">{f.toLabel}</span><span className="text-dim tabular-nums">{num(f.count)}</span>
      </button>
    </li>
  );
}
