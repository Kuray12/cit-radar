"use client";

import { t, ts, tx } from "@/lib/i18n";
import { ArrowRight, Skull, UsersRound } from "lucide-react";
import Link from "next/link";
import { ago, dateTime, human, num, SEV } from "@/lib/format";
import type { Dashboard } from "@/lib/types";
import { Mark, Wordmark } from "../brand";
import { Empty, Loading, StatusBadge } from "../ui";
import { Donut, SERIES } from "./charts";

const All = ({ href, label }: { href: string; label: string }) => <Link href={href} aria-label={t("{0}: view all", label)} className="flex items-center gap-1 text-[13px] text-cyan hover:underline">{tx("View All")} <ArrowRight className="size-4" aria-hidden /></Link>;
const Card = ({ title, href, children }: { title: string; href: string; children: React.ReactNode }) => (
  <section className="panel flex min-h-[288px] min-w-0 flex-col px-3 pt-2.5 pb-2">
    <header className="mb-1.5 flex items-center justify-between"><h2 className="text-[15.5px] font-medium">{title}</h2><All href={href} label={title} /></header>
    {children}
  </section>
);

export function BottomRow({ data }: { data?: Dashboard }) {
  const lead = data?.distribution.items.reduce((a, b) => (b.count > a.count ? b : a));
  const colorOf = (key: string) => SERIES.find((s) => s.key === key)?.color ?? "var(--color-dim)";
  return (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-2 2xl:grid-cols-[337fr_335fr_378fr]">
      <Card title={t("Top Threat Actors")} href="/threat-actors">
        {!data ? <Loading rows={5} /> : !data.top_actors.length ? <Empty title={t("No scored actors yet")}>{tx("Scores appear after actors and ransomware claims are collected and correlated.")}</Empty> : (
          <>
            <ol className="flex-1 space-y-[7px]">
              {data.top_actors.map((a, i) => {
                const color = a.activity_score >= 85 ? SEV.critical : a.activity_score >= 70 ? SEV.high : a.activity_score >= 50 ? SEV.medium : a.activity_score >= 30 ? SEV.low : "var(--color-teal)";
                const Icon = a.kind === "ransomware_group" ? Skull : UsersRound;
                return (
                  <li key={a.id} className="flex items-center gap-2.5">
                    <span className="w-3.5 text-[15px] tabular-nums">{i + 1}</span>
                    <span className="grid size-8 shrink-0 place-items-center rounded-full border" style={{ color, borderColor: color, background: `color-mix(in srgb, ${color} 18%, transparent)` }}><Icon className="size-[18px]" aria-hidden /></span>
                    <span className="min-w-0 flex-1">
                      <Link href={a.path} className="block truncate text-[13px] leading-4 hover:text-cyan">{a.name}</Link>
                      <span className="block truncate text-[11.5px] leading-4 text-soft">{a.kind === "ransomware_group" ? t("Ransomware Group") : t("Threat Actor")}{a.campaign_count ? t(", {0} campaigns", a.campaign_count) : ""}{a.malware_count ? t(", {0} malware", a.malware_count) : ""}</span>
                    </span>
                    <span className="h-1.5 w-[64px] shrink-0 overflow-hidden rounded-full bg-panel-2 sm:w-[76px]" aria-hidden><span className="block h-full rounded-full" style={{ width: `${a.activity_score}%`, background: color }} /></span>
                    <span className="w-9 text-right text-[13px] tabular-nums">{Math.round(a.activity_score)}%</span>
                  </li>
                );
              })}
            </ol>
            <p className="pt-1.5 text-[11px] text-dim">{tx("CIT RADAR score, calculated from activity in the last 30 days. Open an actor for the formula.")}</p>
          </>
        )}
      </Card>
      <Card title={t("Threat Distribution")} href="/correlation">
        {!data ? <Loading rows={5} /> : !data.distribution.total ? <Empty title={t("No activity in this time range")} /> : (
          <>
            <div className="flex flex-1 flex-wrap items-center justify-center gap-x-4 gap-y-3">
              <Donut items={data.distribution.items.map((d) => ({ ...d, label: ts(d.label), color: colorOf(d.key) }))} center={`${num(lead?.pct)}%`} sub={ts(lead?.label ?? "")} />
              <ul className="min-w-[140px] space-y-4 text-[13px]">
                {data.distribution.items.map((d) => <li key={d.key} className="flex items-center gap-2" title={t("{0} records", num(d.count))}><span className="size-2.5 rounded-full" style={{ background: colorOf(d.key) }} /><span className="flex-1">{ts(d.label)}</span><span className="tabular-nums">{num(d.pct)}%</span></li>)}
              </ul>
            </div>
            <p className="text-[11px] text-dim">{tx("{0} new records,", num(data.distribution.total))} {data.distribution.period === "range" ? t("selected range") : ts(data.distribution.period)}</p>
          </>
        )}
      </Card>
      <div className="contents md:max-2xl:[&>section]:col-span-2">
        <Card title={t("Latest Intelligence Reports")} href="/reports/history">
          {!data ? <Loading rows={4} /> : !data.latest_reports.length ? <Empty title={t("No reports yet")}>{tx("Generated reports appear here. Use Generate Report to create the first one.")}</Empty> : (
            <ul className="divide-y divide-line">
              {data.latest_reports.map((r) => (
                <li key={r.id}>
                  <Link href={`/reports/${r.id}`} className="group flex gap-3 py-2">
                    <span className="grid h-[58px] w-[68px] shrink-0 place-items-center rounded border border-cyan/50 bg-[#020c18]" aria-hidden><span><Mark className="mx-auto h-6" /><Wordmark className="mx-auto mt-1 h-[7px]" /></span></span>
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center justify-between gap-2"><span className="truncate text-[12.5px] text-cyan">{tx("{0} report", human(r.category))}</span><span className="flex shrink-0 items-center gap-1.5 text-[11px] text-soft" title={dateTime(r.completed_at)}>{ago(r.completed_at)}<StatusBadge value={r.verification_status} /></span></span>
                      <span className="mt-0.5 block truncate text-[13px] group-hover:text-cyan">{r.title}</span>
                      <span className="mt-0.5 block truncate text-[12px] text-dim">{r.summary.replaceAll("**", "")}</span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}
