"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { geoGraticule10, geoEquirectangular, geoPath } from "d3-geo";
import { select } from "d3-selection";
import { zoom, zoomIdentity, type ZoomBehavior } from "d3-zoom";
import { Globe, Minus, Pause, Play, Plus, X } from "lucide-react";
import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import world from "world-atlas/countries-110m.json";
import { get, type Query } from "@/lib/api";
import centroids from "@/lib/centroids.json";
import cities from "@/lib/cities.json";
import { ago, cn, dateTime, human, num, SEV } from "@/lib/format";
import { useStored } from "@/lib/stored";
import type { MapCountry, MapData, Severity } from "@/lib/types";
import { Button, ErrorNote, Field, Input, SeverityBadge, StatusBadge } from "../ui";
import { FLOW_COLOR, FLOW_LABEL, FlowLayer, FlowPanel, FlowRow, layout, touches, TravelLayer, type Flow } from "./flows";
import { dayRange, isoDay, type Range } from "./view";

const W = 800, H = 314;
const projection = geoEquirectangular().scale(W / (2 * Math.PI)).translate([W / 2, 187]);
const path = geoPath(projection);
const topo = world as unknown as Topology<{ countries: GeometryCollection }>;
const LAND = feature(topo, topo.objects.countries).features.filter((f) => f.id !== "010").map((f) => path(f) ?? "");
const GRID = path(geoGraticule10()) ?? "";
// City lights and links between neighbouring cities are map texture, not threat data.
const POINTS = (cities as [number, number][]).map((c) => projection(c)).filter((p): p is [number, number] => !!p);
const LIGHTS = POINTS.map(([x, y]) => `M${x.toFixed(1)} ${y.toFixed(1)}h.01`).join("");
const MESH = POINTS.flatMap(([x, y], i) => POINTS.slice(i + 1).filter(([a, b]) => Math.hypot(a - x, b - y) < 9).slice(0, 2).map(([a, b]) => `M${x.toFixed(1)} ${y.toFixed(1)}L${a.toFixed(1)} ${b.toFixed(1)}`)).join("");
const LEGEND: Severity[] = ["critical", "high", "medium", "low"];
const WINDOWS = [["1h", t("Last 1h")], ["6h", t("Last 6h")], ["24h", t("Last 24h")], ["7d", t("Last 7d")], ["30d", t("Last 30d")], ["custom", t("Historical")]] as const;

function position(code: string): [number, number] | null {
  const c = (centroids as unknown as Record<string, [number, number]>)[code];
  return c ? projection(c) : null;
}

const isBoolean = (v: unknown): v is boolean => typeof v === "boolean";

export function ThreatMap({ range: shared }: { range: Range }) {
  const svg = useRef<SVGSVGElement>(null);
  const behavior = useRef<ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const [transform, setTransform] = useState(zoomIdentity);
  const [win, setWin] = useState<(typeof WINDOWS)[number][0]>(shared.window);
  const [range, setRange] = useState(shared.window === "custom" ? { start: shared.start, end: shared.end } : { start: isoDay(14), end: isoDay(7) });
  const [kind, setKind] = useState("");
  const [picked, setPicked] = useState<string | null>(null);
  const [shown, setShown] = useState({ claim: true, target: true });
  // Its own switch: Windows often reports "reduced motion", which would leave the arrows still without a way to start them.
  const [moving, setMoving] = useStored<boolean>("citradar.map.moving", true, isBoolean);
  const [flowKey, setFlowKey] = useState<string | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [listing, setListing] = useState(false);
  const live = win !== "custom";
  const query: Query = live ? { window: win, kinds: kind ? [kind] : [] } : { ...(range.start && range.end ? dayRange(range.start, range.end) : {}), kinds: kind ? [kind] : [] };
  const { data, error, refetch } = useQuery({
    queryKey: ["map", query], placeholderData: (p) => p, enabled: live || (!!range.start && !!range.end && range.start <= range.end),
    queryFn: () => get<MapData>("/dashboard/map", query),
  });

  useEffect(() => {
    if (!svg.current) return;
    const z = zoom<SVGSVGElement, unknown>().scaleExtent([1, 8]).translateExtent([[0, 0], [W, H]])
      // The page keeps scrolling normally: the wheel zooms only with Ctrl.
      .filter((e: MouseEvent | WheelEvent) => (e.type === "wheel" ? e.ctrlKey : !e.button))
      .on("zoom", (e: { transform: typeof zoomIdentity }) => setTransform(e.transform));
    behavior.current = z;
    const node = select(svg.current);
    node.call(z);
    return () => { node.on(".zoom", null); };
  }, []);
  const scale = (k: number) => { if (svg.current && behavior.current) behavior.current.scaleBy(select(svg.current), k); };

  const markers = useMemo(() => {
    const top = data?.countries[0]?.count ?? 1;
    return (data?.countries ?? []).flatMap((c) => { const p = position(c.country); return p ? [{ c, p, r: 3 + 7 * Math.sqrt(c.count / top) }] : []; }).reverse();
  }, [data]);
  const country = data?.countries.find((c) => c.country === picked);
  const { flows: all, hubs } = useMemo(() => layout(data, position), [data]);
  // Claims are victim locations, so another location filter hides them.
  const flows = all.filter((f) => shown[f.kind] && (f.kind === "target" || !kind || kind === "victim"));
  const openFlow = (key: string | null) => { setPicked(null); setFlowKey(key); setListing(true); };
  const openCountry = (code: string) => { setListing(false); setFlowKey(null); setPicked(code); };

  return (
    <section className="panel relative flex h-[340px] min-w-0 flex-col overflow-hidden sm:h-[296px]">
      <header className="relative z-10 flex flex-wrap items-center justify-between gap-2 px-3.5 pt-2.5">
        <h2 className="flex items-center gap-2 text-[16px] font-medium"><Globe className="size-6 text-blue" aria-hidden />{tx("Global Threat Map")}</h2>
        <div className="flex items-center gap-2">
          <span className={cn("flex h-6 items-center gap-1.5 rounded-[5px] border px-2 text-[12.5px] font-medium", live ? "border-healthy/30 bg-healthy/10 text-healthy" : "border-line-2 text-soft")}>
            <span className="size-2.5 rounded-full bg-current" />{live ? t("Live") : t("Historical")}
          </span>
          <select aria-label={t("Location type")} value={kind} onChange={(e) => setKind(e.target.value)} className="field hidden h-6 px-1.5 text-[12.5px] sm:block">
            <option value="">{tx("All locations")}</option><option value="victim">{tx("Victim location")}</option><option value="reported_incident">{tx("Incident location")}</option><option value="hosting">{tx("Hosting location")}</option><option value="source_ip">{tx("Source IP")}</option>
          </select>
          <select aria-label={t("Time range")} value={win} onChange={(e) => setWin(e.target.value as typeof win)} className="field h-6 px-1.5 text-[12.5px]">
            {WINDOWS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select>
        </div>
      </header>
      {!live && (
        <div className="relative z-10 flex flex-wrap items-end gap-2 px-3.5 pt-1.5">
          <Field label={t("From")}>{(id) => <Input id={id} type="date" value={range.start} max={range.end} onChange={(e) => setRange({ ...range, start: e.target.value })} />}</Field>
          <Field label={t("To")}>{(id) => <Input id={id} type="date" value={range.end} min={range.start} onChange={(e) => setRange({ ...range, end: e.target.value })} />}</Field>
        </div>
      )}
      <svg ref={svg} viewBox={`0 0 ${W} ${H}`} className="absolute inset-x-0 top-10 h-[calc(100%-4.1rem)] w-full cursor-grab active:cursor-grabbing" role="group" aria-label={t("World map with threat activity by country")}>
        <defs>
          <radialGradient id="land" gradientUnits="userSpaceOnUse" cx="400" cy="120" r="430"><stop stopColor="#15527d" /><stop offset="1" stopColor="#0c3452" /></radialGradient>
          {LEGEND.map((s) => <radialGradient key={s} id={`hot-${s}`}><stop stopColor={SEV[s]} stopOpacity=".9" /><stop offset=".35" stopColor={SEV[s]} stopOpacity=".4" /><stop offset="1" stopColor={SEV[s]} stopOpacity="0" /></radialGradient>)}
        </defs>
        <g transform={transform.toString()}>
          <path d={GRID} fill="none" stroke="#0e3049" strokeWidth={0.4 / transform.k} opacity=".7" />
          <g fill="url(#land)" stroke="#2b7fae" strokeWidth={0.5 / transform.k}>{LAND.map((d, i) => <path key={i} d={d} />)}</g>
          <path d={MESH} stroke="#4fb4e0" strokeWidth={0.35 / transform.k} opacity=".5" fill="none" />
          <path d={LIGHTS} stroke="#a8dcf5" strokeWidth={1.5 / Math.sqrt(transform.k)} strokeLinecap="round" opacity=".75" />
          <FlowLayer flows={flows} hubs={hubs} k={transform.k} focus={picked} active={hover ?? flowKey} onHover={setHover} onPick={openFlow} />
          {markers.map(({ c, p, r }) => {
            const s = c.top_severity in SEV && c.top_severity !== "unrated" && c.top_severity !== "info" ? c.top_severity : "low";
            const size = r / Math.sqrt(transform.k);
            const label = t("{0}: {1} events, highest severity {2}", c.name, num(c.count), c.top_severity);
            return (
              <g key={c.country} transform={`translate(${p[0]} ${p[1]})`} role="button" tabIndex={0} aria-label={label} onClick={() => openCountry(c.country)}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openCountry(c.country); } }} className="cursor-pointer">
                <title>{label}</title>
                <circle r={size * 3} fill={`url(#hot-${s})`} />
                {(s === "critical" || s === "high") && <circle r={size * 2} fill="none" stroke={SEV[s]} strokeWidth={0.9 / transform.k} className="pulse-ring" />}
                <circle r={size * 1.15} fill="none" stroke={SEV[s]} strokeWidth={0.8 / transform.k} opacity=".8" />
                <circle r={size * 0.42} fill={SEV[s]} stroke="#fff" strokeOpacity=".7" strokeWidth={0.5 / transform.k} />
              </g>
            );
          })}
        </g>
      </svg>
      {moving && <TravelLayer flows={flows} width={W} height={H} transform={transform} focus={picked} active={hover ?? flowKey} className="absolute inset-x-0 top-10 h-[calc(100%-4.1rem)] w-full" />}
      {error && <div className="relative z-10 px-3"><ErrorNote error={error} retry={() => void refetch()} /></div>}
      {data && !data.countries.length && <p className="absolute inset-x-0 top-1/2 text-center text-[13px]"><span className="rounded-md border border-line bg-bg/85 px-3 py-1.5">{tx("No event in this window has location evidence.")}</span></p>}
      <div className="absolute bottom-8 left-3 z-10 space-y-1.5">
        <Button size="icon" className="size-7" aria-label={t("Zoom in")} onClick={() => scale(1.6)}><Plus className="size-4" /></Button>
        <Button size="icon" className="flex size-7" aria-label={t("Zoom out")} onClick={() => scale(1 / 1.6)}><Minus className="size-4" /></Button>
        <Button size="icon" className="flex size-7" aria-label={moving ? t("Stop the arrows") : t("Move the arrows")} title={moving ? t("Stop the arrows") : t("Move the arrows")} onClick={() => setMoving(!moving)}>{moving ? <Pause className="size-4" /> : <Play className="size-4" />}</Button>
      </div>
      <footer className="absolute inset-x-0 bottom-1.5 flex flex-wrap items-center justify-center gap-x-3.5 px-2 text-[12px]">
        {LEGEND.map((s) => <span key={s} className="flex items-center gap-1.5"><span className="size-2.5 rounded-full" style={{ background: SEV[s] }} />{human(s)}</span>)}
        {(["claim", "target"] as const).map((k) => (
          <button key={k} type="button" aria-pressed={shown[k]} title={t("Show or hide arrows: {0}", FLOW_LABEL[k].toLowerCase())} onClick={() => { setShown({ ...shown, [k]: !shown[k] }); setFlowKey(null); }} className={cn("flex items-center gap-1.5 hover:text-ink", !shown[k] && "line-through opacity-45")}>
            <svg viewBox="0 0 18 8" className="h-2 w-[18px]" aria-hidden><path d="M0 4H12" stroke={FLOW_COLOR[k]} strokeWidth="1.8" strokeDasharray={k === "target" ? "3 2" : undefined} /><path d="M11 .5L18 4L11 7.5Z" fill={FLOW_COLOR[k]} /></svg>{FLOW_LABEL[k]}
          </button>
        ))}
        <button type="button" onClick={() => openFlow(null)} className="text-cyan hover:underline">{tx("List")}</button>
      </footer>
      {country && data && <CountryPanel country={country} labels={data.location_kinds} flows={flows.filter((f) => touches(f, country.country))} onFlow={openFlow} onClose={() => setPicked(null)} />}
      {listing && data && <FlowPanel flows={flows} active={flowKey} onPick={setFlowKey} onClose={() => { setListing(false); setFlowKey(null); }} located={t("{0} events have a location. {1} have none and are not on the map.", num(data.located), num(data.without_location))} />}
    </section>
  );
}

function CountryPanel({ country, labels, flows, onFlow, onClose }: { country: MapCountry; labels: Record<string, string>; flows: Flow[]; onFlow: (key: string) => void; onClose: () => void }) {
  return (
    <aside aria-label={t("Threat details for {0}", country.name)} className="absolute inset-y-0 right-0 z-20 flex w-[300px] max-w-full flex-col border-l border-line-2 bg-[#04121ff2] p-3 text-[13px]">
      <div className="flex items-start justify-between gap-2">
        <div><h3 className="font-semibold">{country.name}</h3><p className="text-xs text-soft">{tx("{0} events", num(country.count))}</p></div>
        <button type="button" onClick={onClose} aria-label={t("Close details")} className="p-1 text-soft hover:text-ink"><X className="size-4" /></button>
      </div>
      <div className="mt-2 flex flex-wrap gap-1.5">{Object.entries(country.severities).map(([s, n]) => <span key={s} className="flex items-center gap-1 text-xs"><SeverityBadge value={s} />{num(n)}</span>)}</div>
      <ul className="mt-2 space-y-0.5 text-xs text-soft">{Object.entries(country.location_kinds).map(([k, n]) => <li key={k}>{labels[k] ?? k}: {num(n)}</li>)}</ul>
      <ul className="mt-2 min-h-0 flex-1 space-y-1 overflow-y-auto border-t border-line pt-2">
        {flows.length > 0 && <li className="border-b border-line pb-1.5"><p className="text-xs text-soft">{tx("Attack directions")}</p><ul>{flows.slice(0, 8).map((f) => <FlowRow key={f.key} flow={f} onPick={onFlow} />)}</ul></li>}
        {country.events.map((e) => (
          <li key={`${e.path}${e.location_kind}`}>
            <Link href={e.path} className="block rounded px-1.5 py-1 hover:bg-panel-2">
              <span className="flex items-center gap-1.5"><span className="size-2 shrink-0 rounded-full" style={{ background: SEV[e.severity] }} /><span className="truncate">{e.title}</span></span>
              <span className="flex items-center gap-1.5 text-[11px] text-dim" title={dateTime(e.observed_at)}>{human(e.type)}, {human(e.location_kind)}, {ago(e.observed_at)}{e.verification && <StatusBadge value={e.verification} />}</span>
            </Link>
          </li>
        ))}
      </ul>
    </aside>
  );
}
