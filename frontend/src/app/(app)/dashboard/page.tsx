"use client";

import { tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { AssistantPanel } from "@/components/assistant/panel";
import { BottomRow } from "@/components/dashboard/bottom";
import { KpiRow, SummaryRow } from "@/components/dashboard/cards";
import { ThreatMap } from "@/components/dashboard/threat-map";
import { DashboardControls, rangeQuery, useAutoRefresh, useRange } from "@/components/dashboard/view";
import { Trends } from "@/components/dashboard/trends";
import { Gate } from "@/components/shell/me";
import { ErrorNote } from "@/components/ui";
import { get } from "@/lib/api";
import type { Dashboard } from "@/lib/types";

function View() {
  const [range] = useRange();
  const query = rangeQuery(range);
  // A new range resets the map and the trends to it; each can then be changed on its own.
  const key = JSON.stringify(query.window ?? query);
  useAutoRefresh();
  const { data, error, refetch } = useQuery({ queryKey: ["dashboard", query], queryFn: () => get<Dashboard>("/dashboard", query), placeholderData: (p) => p });
  return (
    <div className="space-y-3">
      <h1 className="sr-only">{tx("Dashboard")}</h1>
      <DashboardControls className="justify-end 2xl:hidden" />
      {error && <ErrorNote error={error} retry={() => void refetch()} />}
      <KpiRow data={data} />
      <div className="grid grid-cols-1 gap-3 xl:grid-cols-[minmax(0,1fr)_345px]">
        <div className="min-w-0 space-y-3">
          <div className="grid grid-cols-1 gap-3 2xl:grid-cols-[614fr_448fr]"><ThreatMap key={`m${key}`} range={range} /><Trends key={`t${key}`} range={range} /></div>
          <SummaryRow data={data} />
          <BottomRow data={data} />
        </div>
        {/* The panel takes the height of the left column, and the conversation scrolls inside it. */}
        <div className="relative min-h-[600px]"><AssistantPanel className="absolute inset-0 xl:max-h-[calc(100dvh-5.5rem)] xl:min-h-[600px] 2xl:max-h-none" /></div>
      </div>
    </div>
  );
}
export default function DashboardPage() {
  return <Gate perm="intel.read"><View /></Gate>;
}
