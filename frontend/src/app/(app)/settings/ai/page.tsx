"use client";

import { Suspense } from "react";
import { Models } from "@/components/ai/models";
import { AiAudit, PerformanceTab } from "@/components/ai/performance";
import { Providers } from "@/components/ai/providers";
import { GeneralSettings } from "@/components/ai/settings-forms";
import { Usage } from "@/components/ai/usage";
import { Gate } from "@/components/shell/me";
import { PageHeader, Tabs } from "@/components/ui";
import { useTab } from "@/lib/hooks";

const TABS = [["general", "General"], ["providers", "AI Providers"], ["models", "Model Management"], ["usage", "Token Usage Monitoring"], ["performance", "AI Performance"], ["audit", "AI Audit Logs"]] as const;
const VIEW = { general: <GeneralSettings />, providers: <Providers />, models: <Models />, usage: <Usage />, performance: <PerformanceTab />, audit: <Gate perm="ai.audit.read"><AiAudit /></Gate> };

function View() {
  const [tab, setTab] = useTab(TABS);
  return <><PageHeader title="AI Settings" description="Providers, models, token consumption, cost and performance." /><Tabs label="AI Settings" tabs={TABS} value={tab} onChange={setTab} />{VIEW[tab]}</>;
}
export default function Page() { return <Gate perm="ai.settings.read"><Suspense><View /></Suspense></Gate>; }
