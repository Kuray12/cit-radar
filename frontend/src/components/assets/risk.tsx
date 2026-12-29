import { Building2, Database, Globe, Layers, Mail, Monitor, Package, Router, Server, ShieldCheck, type LucideIcon } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";
import { t, tx } from "@/lib/i18n";
import { cn, num } from "@/lib/format";
import type { AlertCounts, Asset } from "@/lib/types";

const ICONS: [RegExp, LucideIcon][] = [
  [/forti(gate|os|proxy)|pan-?os|palo alto|\basa\b|firepower|check ?point|sophos|sonicwall|firewall|netscaler|ivanti|vpn/i, ShieldCheck],
  [/router|switch|\bios\b|ios[ _]xe|nx-?os|junos|mikrotik|routeros|catalyst|aruba/i, Router],
  [/sql|oracle|mongo|redis|database|mariadb/i, Database],
  [/exchange|zimbra|mail|outlook/i, Mail],
  [/vmware|esxi|vcenter|proxmox|hyper-?v|citrix|docker|kubernetes/i, Layers],
  [/tomcat|nginx|apache|http|\biis\b|wordpress|web|portal|chrome|firefox/i, Globe],
  [/windows (10|11)|macos|laptop|desktop/i, Monitor],
  [/server|linux|ubuntu|debian|red ?hat|centos|windows/i, Server],
];

/** The product decides first; the name a person chose only when the product says nothing. */
export function assetIcon(a: Asset): LucideIcon {
  for (const text of [a.products.map((p) => `${p.vendor} ${p.product}`).join(" "), `${a.model} ${a.name}`]) {
    const hit = ICONS.find(([re]) => re.test(text));
    if (hit) return hit[1];
  }
  return Package;
}

export function Avatar({ icon: Icon = Building2, counts, large }: { icon?: LucideIcon; counts: AlertCounts; large?: boolean }) {
  const color = counts.critical ? "var(--color-critical)" : counts.affected ? "var(--color-high)" : "var(--color-cyan)";
  return (
    <span aria-hidden className={cn("grid shrink-0 place-items-center rounded-lg border", large ? "size-12" : "size-10")}
      style={{ color, borderColor: `color-mix(in srgb, ${color} 40%, transparent)`, background: `color-mix(in srgb, ${color} 12%, transparent)` }}>
      <Icon className={large ? "size-6" : "size-5"} />
    </span>
  );
}

/** Alerts by severity: a bar for the proportion, and the numbers so that colour is never the only sign. */
export function RiskBar({ counts: c }: { counts: AlertCounts }) {
  const parts = [[t("Critical"), c.critical, "bg-critical"], [t("High"), c.high, "bg-high"], [t("Other"), c.affected - c.critical - c.high, "bg-medium"]] as const;
  return (
    <div>
      <div className="flex h-1.5 gap-0.5 overflow-hidden rounded-full bg-line/60" aria-hidden>
        {parts.map(([label, n, color]) => n > 0 && <span key={label} className={cn("min-w-1", color)} style={{ flexGrow: n, flexBasis: 0 }} />)}
      </div>
      <p className="mt-1.5 flex flex-wrap gap-x-3 text-xs text-soft">
        {c.affected ? parts.map(([label, n, color]) => n > 0 && <span key={label} className="flex items-center gap-1.5"><span className={cn("size-1.5 rounded-full", color)} aria-hidden />{label} <span className="font-medium text-ink tabular-nums">{num(n)}</span></span>) : tx("No active alerts")}
      </p>
    </div>
  );
}

export function Tile({ label, value, icon: Icon, tone, href }: { label: string; value: number; icon: LucideIcon; tone?: string; href?: string }) {
  const body: ReactNode = <>
    <span className={cn("grid size-9 shrink-0 place-items-center rounded-md bg-panel-2", value && tone ? tone : "text-cyan")} aria-hidden><Icon className="size-[18px]" /></span>
    <span className="min-w-0"><span className={cn("block text-xl leading-tight font-semibold tabular-nums", value > 0 && tone)}>{num(value)}</span><span className="block text-xs text-soft">{label}</span></span>
  </>;
  const base = "panel flex items-center gap-3 px-3.5 py-3";
  return href && value ? <Link href={href} className={cn(base, "transition-colors hover:border-cyan/60")}>{body}</Link> : <div className={base}>{body}</div>;
}
