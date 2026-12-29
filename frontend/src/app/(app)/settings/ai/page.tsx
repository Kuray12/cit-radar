"use client";

import { t } from "@/lib/i18n";
import { Suspense } from "react";
import { Models } from "@/components/ai/models";
import { AiAudit, PerformanceTab } from "@/components/ai/performance";
import { Providers } from "@/components/ai/providers";
import { GeneralSettings } from "@/components/ai/settings-forms";
import { Usage } from "@/components/ai/usage";
import { Gate } from "@/components/shell/me";
import { PageHeader, Tabs } from "@/components/ui";
import { useTab } from "@/lib/hooks";

const TABS = [["general", t("General")], ["providers", t("AI Providers")], ["models", t("Model Management")], ["usage", t("Token Usage Monitoring")], ["performance", t("AI Performance")], ["audit", t("AI Audit Logs")]] as const;
const VIEW = { general: <GeneralSettings />, providers: <Providers />, models: <Models />, usage: <Usage />, performance: <PerformanceTab />, audit: <Gate perm="ai.audit.read"><AiAudit /></Gate> };

function View() {
  const [tab, setTab] = useTab(TABS);
  return <><PageHeader title={t("AI Settings")} description={t("Providers, models, token consumption, cost and performance.")} /><Tabs label={t("AI Settings")} tabs={TABS} value={tab} onChange={setTab} />{VIEW[tab]}</>;
}
export default function Page() { return <Gate perm="ai.settings.read"><Suspense><View /></Suspense></Gate>; }
