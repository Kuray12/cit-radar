"use client";

import { t, tx } from "@/lib/i18n";
import { useIsFetching, useQueryClient, type Query as CachedQuery } from "@tanstack/react-query";
import { CalendarRange, Check, ChevronDown, RefreshCw, Timer } from "lucide-react";
import { DropdownMenu as M } from "radix-ui";
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import type { Query } from "@/lib/api";
import { cn, day } from "@/lib/format";
import { useStored } from "@/lib/stored";
import { Button, Dialog, Field, Input, Select } from "../ui";

export type RangeWindow = "24h" | "7d" | "30d" | "custom";
export interface Range { window: RangeWindow; start: string; end: string }
const RANGES: [RangeWindow, string][] = [["24h", t("Last 24 hours")], ["7d", t("Last 7 days")], ["30d", t("Last 30 days")]];
const REFRESH: [number, string][] = [[0, t("Off")], [30, "30s"], [60, "1m"], [300, "5m"]];
const UNITS = { seconds: 1, minutes: 60, hours: 3600 } as const;
const MIN_REFRESH = 10, MAX_REFRESH = 86400;

export const isoDay = (offset: number) => { const d = new Date(Date.now() - offset * 86400000); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };
/** Whole days in the viewer's own time zone. */
export const dayRange = (start: string, end: string) => ({ start: new Date(`${start}T00:00:00`).toISOString(), end: new Date(`${end}T23:59:59`).toISOString() });
const isDay = (v: unknown): v is string => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v));

const isRange = (v: unknown): v is Range => {
  const r = v as Range | null;
  return !!r && (RANGES.some(([k]) => k === r.window) || (r.window === "custom" && isDay(r.start) && isDay(r.end) && r.start <= r.end));
};
const isRefresh = (v: unknown): v is number => typeof v === "number" && (v === 0 || (v >= MIN_REFRESH && v <= MAX_REFRESH));

export const useRange = () => useStored<Range>("citradar.range", { window: "24h", start: "", end: "" }, isRange);
export const useRefresh = () => useStored<number>("citradar.refresh", 60, isRefresh);
export const rangeQuery = (r: Range): Query => (r.window === "custom" ? dayRange(r.start, r.end) : { window: r.window });

const KEYS = ["dashboard", "map", "trends", "freshness"];
const mine = (q: CachedQuery) => KEYS.includes(String(q.queryKey[0]));
function useReload() {
  const qc = useQueryClient();
  return useCallback(() => qc.invalidateQueries({ predicate: mine }), [qc]);
}

/** Reload dashboard data on the chosen interval. A hidden tab waits and catches up when it is shown again. */
export function useAutoRefresh() {
  const [seconds] = useRefresh();
  const reload = useReload();
  const last = useRef(0);
  useEffect(() => {
    last.current = Date.now();
    if (!seconds) return;
    const run = () => { if (!document.hidden && Date.now() - last.current >= seconds * 1000 - 250) { last.current = Date.now(); void reload(); } };
    const timer = setInterval(run, Math.min(seconds * 1000, 60_000));
    document.addEventListener("visibilitychange", run);
    return () => { clearInterval(timer); document.removeEventListener("visibilitychange", run); };
  }, [seconds, reload]);
}

const short = (s: number) => (s === 0 ? t("Off") : s % 3600 === 0 ? `${s / 3600}h` : s % 60 === 0 ? `${s / 60}m` : `${s}s`);

function Menu({ icon, label, title, children }: { icon: ReactNode; label: string; title: string; children: ReactNode }) {
  return (
    <M.Root>
      <M.Trigger aria-label={`${title}: ${label}`} title={title} className="field flex h-7 items-center gap-1.5 px-2 text-[12.5px] whitespace-nowrap hover:border-cyan/50">{icon}{label}<ChevronDown className="size-3.5 text-dim" aria-hidden /></M.Trigger>
      <M.Portal><M.Content align="end" sideOffset={6} className="z-50 min-w-44 rounded-lg border border-line-2 bg-panel p-1.5 text-[13px] shadow-2xl">
        <M.Label className="px-2.5 pt-1 pb-1.5 text-xs text-dim">{title}</M.Label>{children}
      </M.Content></M.Portal>
    </M.Root>
  );
}
function Choice({ on, onPick, children }: { on: boolean; onPick: () => void; children: ReactNode }) {
  return <M.CheckboxItem checked={on} onCheckedChange={onPick} className="flex cursor-pointer items-center justify-between gap-4 rounded px-2.5 py-1.5 outline-none data-[highlighted]:bg-panel-2">{children}<M.ItemIndicator><Check className="size-4 text-cyan" aria-hidden /></M.ItemIndicator></M.CheckboxItem>;
}

function RangeDialog({ value, onClose, onSave }: { value: Range; onClose: () => void; onSave: (r: Range) => void }) {
  const [start, setStart] = useState(value.start || isoDay(14));
  const [end, setEnd] = useState(value.end || isoDay(0));
  const submit = (e: FormEvent) => { e.preventDefault(); onSave({ window: "custom", start, end }); };
  return (
    <Dialog open onClose={onClose} title={t("Custom time range")} description={t("At most one year. Applies to the cards, map and trends of the dashboard.")}>
      <form onSubmit={submit} className="space-y-4">
        <div className="grid grid-cols-2 gap-3">
          <Field label={t("From")}>{(id) => <Input id={id} type="date" required min={isoDay(365)} max={end} value={start} onChange={(e) => setStart(e.target.value)} />}</Field>
          <Field label={t("To")}>{(id) => <Input id={id} type="date" required min={start} max={isoDay(0)} value={end} onChange={(e) => setEnd(e.target.value)} />}</Field>
        </div>
        <Button type="submit" variant="primary">{tx("Apply")}</Button>
      </form>
    </Dialog>
  );
}

function RefreshDialog({ value, onClose, onSave }: { value: number; onClose: () => void; onSave: (s: number) => void }) {
  const start = value && value % 3600 === 0 ? "hours" : value && value % 60 === 0 ? "minutes" : "seconds";
  const [unit, setUnit] = useState<keyof typeof UNITS>(value ? start : "minutes");
  const [amount, setAmount] = useState(String(value ? value / UNITS[start] : 10));
  const seconds = Number(amount) * UNITS[unit];
  const ok = Number.isInteger(seconds) && seconds >= MIN_REFRESH && seconds <= MAX_REFRESH;
  return (
    <Dialog open onClose={onClose} title={t("Custom refresh interval")} description={t("From 10 seconds to 24 hours.")}>
      <form onSubmit={(e) => { e.preventDefault(); if (ok) onSave(seconds); }} className="space-y-4">
        <div className="grid grid-cols-2 gap-3">
          <Field label={t("Every")}>{(id) => <Input id={id} type="number" min={1} step={1} required value={amount} onChange={(e) => setAmount(e.target.value)} />}</Field>
          <Field label={t("Unit")}>{(id) => <Select id={id} className="w-full" value={unit} onChange={(e) => setUnit(e.target.value as keyof typeof UNITS)}>{Object.keys(UNITS).map((u) => <option key={u} value={u}>{u}</option>)}</Select>}</Field>
        </div>
        <Button type="submit" variant="primary" disabled={!ok}>{tx("Apply")}</Button>
      </form>
    </Dialog>
  );
}

/** Time range, refresh interval and reload button of the dashboard. */
export function DashboardControls({ className }: { className?: string }) {
  const [range, setRange] = useRange();
  const [refresh, setRefresh] = useRefresh();
  const [dialog, setDialog] = useState<"range" | "refresh" | null>(null);
  const reload = useReload();
  const busy = useIsFetching({ predicate: mine }) > 0;
  const label = range.window === "custom" ? `${day(`${range.start}T00:00:00`).slice(0, 6)} – ${day(`${range.end}T00:00:00`).slice(0, 6)}` : range.window;
  const preset = REFRESH.some(([s]) => s === refresh);
  return (
    <div className={cn("flex items-center gap-1.5", className)}>
      <Menu title={t("Time range")} label={label} icon={<CalendarRange className="size-4 text-cyan" aria-hidden />}>
        {RANGES.map(([k, l]) => <Choice key={k} on={range.window === k} onPick={() => setRange({ ...range, window: k })}>{l}</Choice>)}
        <Choice on={range.window === "custom"} onPick={() => setDialog("range")}>{tx("Custom…")}</Choice>
      </Menu>
      <Menu title={t("Auto refresh")} label={short(refresh)} icon={<Timer className="size-4 text-cyan" aria-hidden />}>
        {REFRESH.map(([s, l]) => <Choice key={s} on={refresh === s} onPick={() => setRefresh(s)}>{l}</Choice>)}
        <Choice on={!preset} onPick={() => setDialog("refresh")}>{preset ? t("Custom…") : t("Custom ({0})…", short(refresh))}</Choice>
      </Menu>
      <button type="button" onClick={() => void reload()} aria-label={t("Refresh now")} title={t("Refresh now")} className="field grid size-7 place-items-center text-soft hover:border-cyan/50 hover:text-cyan"><RefreshCw className={cn("size-4", busy && "animate-spin")} aria-hidden /></button>
      {dialog === "range" && <RangeDialog value={range} onClose={() => setDialog(null)} onSave={(r) => { setRange(r); setDialog(null); }} />}
      {dialog === "refresh" && <RefreshDialog value={refresh} onClose={() => setDialog(null)} onSave={(s) => { setRefresh(s); setDialog(null); }} />}
    </div>
  );
}
