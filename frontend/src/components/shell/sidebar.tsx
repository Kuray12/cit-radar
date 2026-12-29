"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronsLeft, ChevronsRight, CircleHelp, X, XCircle } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { get } from "@/lib/api";
import { cn, compact as short, num } from "@/lib/format";
import { useStored } from "@/lib/stored";
import type { AlertSummary, Health } from "@/lib/types";
import { SidebarLogo } from "../brand";
import { Tip } from "../ui";
import { useMe } from "./me";
import { NAV, type NavItem } from "./nav";

const useStatus = () => useQuery({ queryKey: ["status"], queryFn: () => get<Pick<Health, "status" | "problems" | "resources" | "checked_at">>("/system/status"), refetchInterval: 30_000 });

const useAssetAlerts = (enabled: boolean) => useQuery({ queryKey: ["asset-alerts", "summary"], queryFn: () => get<AlertSummary>("/asset-alerts/summary"), refetchInterval: 60_000, enabled });

function Item({ item, active, compact, onNavigate }: { item: NavItem; active: boolean; compact: boolean; onNavigate: () => void }) {
  const Icon = item.icon;
  const open = useAssetAlerts(item.count === "assets").data?.open ?? 0;
  const label = item.count && open ? `${item.label} (${num(open)})` : item.label;
  const main = item.href === "/dashboard";
  const link = (
    <Link href={item.href} onClick={onNavigate} aria-current={active ? "page" : undefined} aria-label={compact || (item.count && open) ? label : undefined}
      className={cn("relative flex items-center rounded-md text-[13px] transition-colors", compact ? "h-8 justify-center" : main ? "h-9 gap-3.5 pl-7 text-[14.5px]" : "h-[25px] gap-4 pl-[30px]",
        active ? "bg-[linear-gradient(90deg,#0b7c8f66,#0b5b6b40)] font-medium text-cyan" : "text-[#b5cbdc] hover:bg-panel-2 hover:text-ink")}>
      {active && <span className="absolute inset-y-0 left-0 w-[3px] rounded-r bg-cyan shadow-[0_0_10px_#12e2f5]" aria-hidden />}
      <Icon className={cn("shrink-0", main ? "size-[19px]" : "size-4")} aria-hidden />
      {!compact && <span className="min-w-0 flex-1 truncate">{item.label}</span>}
      {!compact && item.badge && <span className="mr-3 rounded-full bg-cyan/25 px-1.5 text-[10px] font-semibold text-cyan" aria-hidden>AI</span>}
      {item.count && open > 0 && (compact
        ? <span className="absolute top-1 right-2 size-2 rounded-full bg-critical" aria-hidden />
        : <span className="mr-3 rounded-full bg-critical px-1.5 text-[10px] font-semibold text-white tabular-nums" aria-hidden>{short(open)}</span>)}
    </Link>
  );
  return compact ? <Tip text={label}>{link}</Tip> : link;
}

function SystemStatus({ compact }: { compact: boolean }) {
  const { can } = useMe();
  const { data, isError } = useStatus();
  const state = isError ? "down" : data?.status ?? "checking";
  const view = {
    healthy: [CheckCircle2, "healthy", t("System Healthy"), t("All services operational")], degraded: [AlertTriangle, "medium", t("System Degraded"), data?.problems.join(", ") ?? ""],
    down: [XCircle, "critical", t("System Problem"), data?.problems.join(", ") ?? t("The status check failed")], checking: [CircleHelp, "dim", t("Checking"), t("Reading service status")],
  } as const;
  const [Icon, color, title, note] = view[state as keyof typeof view] ?? view.checking;
  const c = `var(--color-${color})`;
  const body = (
    <span className={cn("flex items-center gap-3 rounded-lg border", compact ? "justify-center p-2" : "px-3.5 py-3")} style={{ borderColor: `color-mix(in srgb, ${c} 55%, transparent)`, background: `color-mix(in srgb, ${c} 12%, transparent)` }}>
      <Icon className="size-6 shrink-0" style={{ color: c }} aria-hidden />
      {!compact && <span className="min-w-0"><span className="block text-[13.5px] font-medium" style={{ color: c }}>{title}</span><span className="block truncate text-xs text-soft" title={note}>{note}</span></span>}
    </span>
  );
  const link = can("system.read") ? <Link href="/system" aria-label={`${title}. ${note}`}>{body}</Link> : <div>{body}</div>;
  return compact ? <Tip text={`${title}. ${note}`}>{link}</Tip> : link;
}

const isNames = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");
const NONE: string[] = [];

export function Sidebar({ compact, onToggle, open, onClose }: { compact: boolean; onToggle: () => void; open: boolean; onClose: () => void }) {
  const path = usePathname();
  const { can } = useMe();
  const small = compact && !open;
  const [closed, setClosed] = useStored<string[]>("citradar.sidebar.closed", NONE, isNames);
  return (
    <>
      {open && <div className="fixed inset-0 z-30 bg-[#00060dcc] lg:hidden" onClick={onClose} aria-hidden />}
      <aside className={cn("fixed inset-y-0 left-0 z-40 flex flex-col border-r border-line bg-[linear-gradient(180deg,#03101c,#020b15)] transition-transform lg:translate-x-0", open ? "translate-x-0" : "-translate-x-full", small ? "w-16" : "w-[216px]")}>
        <div className={cn("flex h-[68px] shrink-0 items-center", small ? "justify-center" : "justify-between pl-3.5")}>
          <Link href="/dashboard" aria-label={t("CIT RADAR dashboard")} onClick={onClose}><SidebarLogo compact={small} /></Link>
          {open && <button type="button" onClick={onClose} aria-label={t("Close menu")} className="mr-3 p-1 text-soft lg:hidden"><X className="size-5" /></button>}
        </div>
        <nav aria-label={t("Main")} className="min-h-0 flex-1 overflow-y-auto pr-2.5 pb-3 pl-0">
          {NAV.map(({ group, items }) => {
            const visible = items.filter((i) => can(i.perm));
            if (!visible.length) return null;
            const shut = !!group && !small && closed.includes(group);
            const isActive = (i: NavItem) => path === i.href || (path.startsWith(`${i.href}/`) && !items.some((o) => o !== i && o.href.startsWith(i.href) && path.startsWith(o.href)));
            // A closed group still shows the page the user is on.
            const rows = shut ? visible.filter(isActive) : visible;
            const id = `nav-${(group ?? "main").toLowerCase().replace(/\W+/g, "-")}`;
            return (
              <div key={group ?? "main"} className={small ? "mb-1 border-b border-line/60 pb-1" : "mb-1.5"}>
                {group && !small && (
                  <h2>
                    <button type="button" aria-expanded={!shut} aria-controls={id} onClick={() => setClosed(shut ? closed.filter((g) => g !== group) : [...closed, group])} className="flex w-full items-center justify-between rounded-md pt-1.5 pr-2 pb-1 pl-[22px] text-left text-[13px] font-medium text-[#d5e6f2] hover:text-cyan">
                      {group}<ChevronDown className={cn("size-3.5 text-dim transition-transform", shut && "-rotate-90")} aria-hidden />
                    </button>
                  </h2>
                )}
                <div id={id} className="space-y-px">
                  {rows.map((i) => <Item key={i.href} item={i} compact={small} onNavigate={onClose} active={isActive(i)} />)}
                </div>
              </div>
            );
          })}
        </nav>
        <div className="shrink-0 space-y-2 px-3 pb-3">
          <SystemStatus compact={small} />
          <button type="button" onClick={onToggle} aria-label={small ? t("Expand sidebar") : t("Collapse sidebar")} className="hidden h-6 w-full items-center justify-center gap-1.5 rounded text-xs text-dim hover:text-ink lg:flex">
            {small ? <ChevronsRight className="size-4" /> : <><ChevronsLeft className="size-4" />{tx("Collapse")}</>}
          </button>
        </div>
      </aside>
    </>
  );
}
