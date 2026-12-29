"use client";

import { t, ts, tx } from "@/lib/i18n";
import { AlertTriangle, ArrowDown, ArrowRight, ArrowUp, Bug, Crosshair, Fish, RadioTower, ShieldCheck, Skull, type LucideIcon } from "lucide-react";
import Link from "next/link";
import { compact, num } from "@/lib/format";
import type { Dashboard, Metric, Summary } from "@/lib/types";
import { Skeleton } from "../ui";
import { Sparkline } from "./charts";

type Kpi = keyof Dashboard["kpis"];
const KPIS: { key: Kpi; label: string; icon: LucideIcon; color: string; href: string; hint: string }[] = [
  { key: "total_threats", label: t("Total Threats"), icon: ShieldCheck, color: "var(--color-teal)", href: "/correlation", hint: t("New CVEs, ransomware claims, phishing indicators, incidents and IOCs") },
  { key: "critical_alerts", label: t("Critical Alerts"), icon: AlertTriangle, color: "var(--color-critical)", href: "/vulnerabilities?severity=critical", hint: t("New records with critical severity") },
  { key: "active_campaigns", label: t("Active Campaigns"), icon: Crosshair, color: "var(--color-blue)", href: "/campaigns", hint: t("Campaigns with recorded activity") },
  { key: "new_cves", label: t("New CVEs"), icon: Bug, color: "var(--color-violet)", href: "/vulnerabilities", hint: t("CVEs published") },
  { key: "ransomware_groups", label: t("Ransomware Groups"), icon: Skull, color: "var(--color-high)", href: "/ransomware?tab=groups", hint: t("Groups that claimed at least one victim") },
];

function Change({ m }: { m: Metric }) {
  if (m.change_pct === null) return null;
  const Icon = m.change_pct < 0 ? ArrowDown : ArrowUp;
  // More threats is worse, so an increase is not shown in green.
  const color = m.change_pct > 0 ? "text-high" : m.change_pct < 0 ? "text-healthy" : "text-soft";
  return (
    <span className={`inline-flex items-center gap-0.5 text-[13px] ${color}`} title={t("{0} in the {1}", num(m.previous), ts(m.compare ?? "") || t("previous period"))}>
      <Icon className="size-3.5" aria-hidden />{m.change_pct > 0 ? "+" : ""}{Math.abs(m.change_pct) >= 1000 ? num(Math.round(m.change_pct)) : num(m.change_pct)}%
    </span>
  );
}

export function KpiRow({ data }: { data?: Dashboard }) {
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 md:grid-cols-3 xl:grid-cols-5">
      {KPIS.map(({ key, label, icon: Icon, color, href, hint }) => {
        const m = data?.kpis[key];
        return (
          <Link key={key} href={href} title={m ? t("{0}. Period: {1}", hint, m.period) : hint} className="panel relative flex h-[98px] items-start gap-3.5 overflow-hidden px-4 py-3.5 transition-colors hover:border-line-2">
            <Icon className="mt-0.5 size-[42px] shrink-0" strokeWidth={1.8} style={{ color, filter: `drop-shadow(0 0 7px color-mix(in srgb, ${color} 60%, transparent))` }} aria-hidden />
            <div className="relative z-10 min-w-0">
              <p className="truncate text-[14px] text-[#d5e6f2]">{label}{m && (key === "total_threats" || key === "new_cves") && m.period.length < 5 ? ` (${ts(m.period)})` : ""}</p>
              {!m ? <Skeleton className="mt-2 h-7 w-24" /> : m.available ? (
                <>
                  <p className="mt-0.5 flex items-baseline gap-2.5"><span className="text-[25px] leading-8 font-semibold tabular-nums">{compact(m.value)}</span><Change m={m} /></p>
                  <p className="truncate text-[11px] text-dim">{m.previous === null ? t("No earlier period") : t("{0} in prev. {1}", num(m.previous), ts(m.compare?.replace("previous ", "") ?? ""))}</p>
                </>
              ) : <p className="mt-1.5 text-[13px] text-soft">{tx("No data collected yet")}</p>}
            </div>
            {m?.available && <Sparkline values={m.sparkline} color={color} className="absolute right-3 bottom-2 h-10 w-[27%] opacity-90 xl:max-2xl:opacity-35" />}
          </Link>
        );
      })}
    </div>
  );
}

const SUMMARIES: { key: keyof Dashboard["summaries"]; label: string; icon: LucideIcon; iconColor: string; color: string; href: string }[] = [
  { key: "cve", label: t("CVE Intelligence"), icon: Bug, iconColor: "var(--color-critical)", color: "var(--color-blue)", href: "/vulnerabilities" },
  { key: "ransomware", label: t("Ransomware Intel"), icon: Skull, iconColor: "var(--color-high)", color: "var(--color-critical)", href: "/ransomware" },
  { key: "phishing", label: t("Phishing Intelligence"), icon: Fish, iconColor: "var(--color-medium)", color: "var(--color-medium)", href: "/phishing" },
  { key: "cyber_attack", label: t("Cyber Attack Monitor"), icon: RadioTower, iconColor: "var(--color-cyan)", color: "var(--color-teal)", href: "/cyber-attacks" },
];

export function SummaryRow({ data }: { data?: Dashboard }) {
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 2xl:grid-cols-4">
      {SUMMARIES.map(({ key, label, icon: Icon, iconColor, color, href }) => {
        const s: Summary | undefined = data?.summaries[key];
        const second = s?.secondary[0];
        return (
          <section key={key} className="panel relative h-[124px] overflow-hidden px-4 py-2.5">
            <h2 className="flex items-center gap-2.5 text-[15px]"><Icon className="size-7" strokeWidth={1.8} style={{ color: iconColor }} aria-hidden />{label}</h2>
            {!s ? <Skeleton className="mt-3 h-7 w-28" /> : s.available ? (
              <>
                <p className="mt-1 flex items-baseline gap-3"><span className="text-[25px] leading-8 font-semibold tabular-nums">{num(s.value)}</span><Change m={s} /><span className="text-[11px] text-dim">{ts(s.period)}</span></p>
                {second && <p className="mt-1.5 text-[12.5px] text-[#d5e6f2]">{num(second.value)} {ts(second.label)}</p>}
                <Sparkline values={s.sparkline} color={color} className="absolute top-11 right-3 h-9 w-[29%]" />
              </>
            ) : <p className="mt-3 text-[13px] text-soft">{tx("No data collected yet")}</p>}
            <Link href={href} className="absolute right-3 bottom-2 flex items-center gap-1 text-[12.5px] text-cyan hover:underline" aria-label={t("{0}: view details", label)}>{tx("View Details")} <ArrowRight className="size-3.5" aria-hidden /></Link>
          </section>
        );
      })}
    </div>
  );
}
