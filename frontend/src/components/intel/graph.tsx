"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type SimulationNodeDatum } from "d3-force";
import Link from "next/link";
import { useMemo, useState } from "react";
import { get } from "@/lib/api";
import { human, safeUrl, SEV } from "@/lib/format";
import type { GraphData } from "@/lib/types";
import { Empty, ErrorNote, ExtLink, Skeleton, StatusBadge } from "../ui";

const COLOR: Record<string, string> = { vulnerability: "#1e96ff", advisory: "#5fb4ff", ransomware_group: "#ff2f45", victim: "#ff8a1f", phishing: "#ffc21a", incident: "#13d3c0", news: "#9fb6c8", ioc: "#a55cff", actor: "#ff5c8a", malware: "#e36bff", campaign: "#17e070" };
const W = 900, H = 460;
type Node = GraphData["nodes"][number] & SimulationNodeDatum;

export function Graph({ type, id, depth = 2 }: { type: string; id: string | number; depth?: number }) {
  const { data, error } = useQuery({ queryKey: ["graph", type, id, depth], queryFn: () => get<GraphData>(`/correlation/graph/${type}/${id}`, { depth }) });
  const [picked, setPicked] = useState<number | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const layout = useMemo(() => {
    if (!data) return null;
    const nodes: Node[] = data.nodes.map((n) => ({ ...n }));
    const links = data.edges.map((e) => ({ ...e }));
    const sim = forceSimulation(nodes).force("link", forceLink<Node, (typeof links)[number]>(links as never).id((n) => n.id).distance(70)).force("charge", forceManyBody().strength(-170))
      .force("center", forceCenter(W / 2, H / 2)).force("x", forceX(W / 2).strength(0.04)).force("y", forceY(H / 2).strength(0.11)).force("collide", forceCollide(20)).stop();
    for (let i = 0; i < 260; i++) sim.tick();
    for (const n of nodes) { n.x = Math.min(W - 60, Math.max(60, n.x ?? 0)); n.y = Math.min(H - 24, Math.max(18, n.y ?? 0)); }
    return { nodes, byId: new Map(nodes.map((n) => [n.id, n])) };
  }, [data]);
  if (error) return <ErrorNote error={error} />;
  if (!data || !layout) return <Skeleton className="h-72" />;
  if (data.nodes.length < 2) return <Empty title={t("No relationships with evidence")}>{tx("Relationships are created only when a source links two records. Similar words are not enough.")}</Empty>;
  const edge = data.edges.find((e) => e.id === picked);
  const types = [...new Set(data.nodes.map((n) => n.type))];
  return (
    <div>
      {/* On phones the graph keeps a readable size and scrolls sideways, starting at the record itself. */}
      <div className="overflow-x-auto" ref={(d) => { if (d) d.scrollLeft = (d.scrollWidth - d.clientWidth) / 2; }}>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full max-md:w-[680px] max-md:max-w-none rounded border border-line bg-bg/60" role="group" aria-label={t("Relationship graph with {0} records", data.nodes.length)}>
        {data.edges.map((e) => {
          const a = layout.byId.get(e.source), b = layout.byId.get(e.target);
          if (!a || !b) return null;
          const on = picked === e.id || hover === e.source || hover === e.target;
          return (
            <g key={e.id} role="button" tabIndex={0} aria-label={`${a.title} ${e.rel_type} ${b.title}`} onClick={() => setPicked(e.id)} onKeyDown={(k) => { if (k.key === "Enter") setPicked(e.id); }} className="cursor-pointer">
              <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="transparent" strokeWidth="10" />
              <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={on ? "#12e2f5" : "#2a6484"} strokeWidth={on ? 2 : 1} strokeDasharray={e.confidence === "low" ? "3 3" : undefined} />
            </g>
          );
        })}
        {layout.nodes.map((n) => (
          <Link key={n.id} href={n.path} aria-label={`${human(n.type)}: ${n.title}`} onMouseEnter={() => setHover(n.id)} onMouseLeave={() => setHover(null)}>
            <circle cx={n.x} cy={n.y} r={n.level === 0 ? 12 : n.level === 1 ? 7.5 : 5.5} fill={COLOR[n.type] ?? "#7391a7"} stroke={n.level === 0 ? "#fff" : SEV[n.severity]} strokeWidth="1.5" />
            <text x={n.x} y={(n.y ?? 0) + (n.level === 0 ? 25 : 18)} textAnchor="middle" fontSize={n.level === 0 ? 13 : 10} fill={n.level === 2 && hover !== n.id ? "#7391a7" : "#d5e6f2"} className="pointer-events-none">{n.title.length > 24 && hover !== n.id ? `${n.title.slice(0, 23)}…` : n.title}</text>
          </Link>
        ))}
      </svg>
      </div>
      <p className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs text-soft">{types.map((t) => <span key={t} className="flex items-center gap-1"><span className="size-2 rounded-full" style={{ background: COLOR[t] }} />{human(t)}</span>)}<span className="text-dim">{tx("Select a line to see its evidence. Dashed lines have low confidence.")}{data.truncated && ` ${t("The graph is limited to 90 records.")}`}</span></p>
      {edge && (
        <div className="mt-3 rounded border border-line-2 p-3 text-[13px]">
          <p className="font-medium">{layout.byId.get(edge.source)?.title} {human(edge.rel_type).toLowerCase()} {layout.byId.get(edge.target)?.title} <StatusBadge value={edge.confidence} label={t("{0} confidence", human(edge.confidence))} /></p>
          <p className="mt-1 text-soft">{ts(edge.basis)}</p>
          <EvidenceItems items={edge.evidence} />
        </div>
      )}
    </div>
  );
}

export function EvidenceItems({ items }: { items: { source: string; url: string; excerpt: string }[] }) {
  return <ul className="mt-1.5 space-y-1 text-xs text-soft">{items.map((e, i) => <li key={i}><span className="text-dim">{human(e.source)}: </span>{e.excerpt} {safeUrl(e.url) && <ExtLink href={safeUrl(e.url)}>{tx("Source")}</ExtLink>}</li>)}</ul>;
}
