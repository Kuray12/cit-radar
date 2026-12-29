"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { Sparkles } from "lucide-react";
import { useState } from "react";
import { AssistantPanel } from "@/components/assistant/panel";
import { BottomRow } from "@/components/dashboard/bottom";
import { KpiRow, SummaryRow } from "@/components/dashboard/cards";
import { ThreatMap } from "@/components/dashboard/threat-map";
import { DashboardControls, rangeQuery, useAutoRefresh, useRange } from "@/components/dashboard/view";
import { Trends } from "@/components/dashboard/trends";
import { Gate } from "@/components/shell/me";
import { ErrorNote } from "@/components/ui";
import { get } from "@/lib/api";
import { cn } from "@/lib/format";
import { useStored } from "@/lib/stored";
import type { Dashboard } from "@/lib/types";

const isBool = (v: unknown): v is boolean => typeof v === "boolean";

function View() {
  const [assistant, setAssistant] = useStored("citradar.assistant.open", false, isBool);
  // Once opened, the panel stays mounted while minimized, so the conversation and a half-filled form are kept.
  const [used, setUsed] = useState(false);
  const toggle = (open: boolean) => {
    setUsed(true);
    setAssistant(open);
    requestAnimationFrame(() => document.getElementById(open ? "assistant-minimize" : "assistant-open")?.focus());
  };
  const [range] = useRange();
  const query = rangeQuery(range);
  // A new range resets the map and the trends to it; each can then be changed on its own.
  const key = JSON.stringify(query.window ?? query);
  useAutoRefresh();
  const { data, error, refetch } = useQuery({ queryKey: ["dashboard", query], queryFn: () => get<Dashboard>("/dashboard", query), placeholderData: (p) => p });
  return (
    <div className={cn("space-y-3", !assistant && "pb-14")}>
      <h1 className="sr-only">{tx("Dashboard")}</h1>
      <DashboardControls className="justify-end 2xl:hidden" />
      {error && <ErrorNote error={error} retry={() => void refetch()} />}
      <KpiRow data={data} />
      <div className={cn("grid grid-cols-1 gap-3", assistant && "xl:grid-cols-[minmax(0,1fr)_345px]")}>
        <div className="min-w-0 space-y-3">
          <div className="grid grid-cols-1 gap-3 2xl:grid-cols-[614fr_448fr]"><ThreatMap key={`m${key}`} range={range} /><Trends key={`t${key}`} range={range} /></div>
          <SummaryRow data={data} />
          <BottomRow data={data} />
        </div>
        {/* Wide screens: a column as high as the left one, with the conversation scrolling inside. Smaller screens: a sheet over the page. */}
        {(assistant || used) && (
          <div className={cn("fixed inset-x-2 top-[67px] bottom-2 z-30 sm:left-auto sm:w-[380px] xl:relative xl:inset-auto xl:z-auto xl:min-h-[600px] xl:w-auto", !assistant && "hidden")}>
            <AssistantPanel onMinimize={() => toggle(false)} className="absolute inset-0 max-xl:bg-[#04121f] max-xl:shadow-2xl xl:max-h-[calc(100dvh-5.5rem)] xl:min-h-[600px] 2xl:max-h-none" />
          </div>
        )}
      </div>
      {!assistant && (
        <button type="button" id="assistant-open" onClick={() => toggle(true)} aria-label={t("Open AI Assistant")} className="fixed right-4 bottom-4 z-20 flex items-center gap-2 rounded-full border border-cyan/60 bg-[#06223a] px-4 py-2.5 text-[13.5px] font-medium shadow-[0_0_18px_#00c8ff40] transition-colors hover:border-cyan hover:bg-[#0a3150]">
          <Sparkles className="size-5 text-cyan" aria-hidden />{tx("AI Assistant")}
        </button>
      )}
    </div>
  );
}
export default function DashboardPage() {
  return <Gate perm="intel.read"><View /></Gate>;
}
