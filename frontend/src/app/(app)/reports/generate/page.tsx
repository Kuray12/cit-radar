"use client";

import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "next/navigation";
import { Suspense } from "react";
import type { Preset, ReportConfig } from "@/components/reports/report-form";
import { ReportTabs } from "@/components/reports/subject-form";
import type { Template } from "@/components/reports/types";
import { Gate } from "@/components/shell/me";
import { ErrorNote, Loading, PageHeader, Panel } from "@/components/ui";
import { get } from "@/lib/api";

function View() {
  const params = useSearchParams();
  const id = Number(params.get("template"));
  const { data, error } = useQuery({ queryKey: ["templates"], enabled: id > 0, queryFn: () => get<Template[]>("/report-templates") });
  const t = data?.find((x) => x.id === id);
  if (error) return <ErrorNote error={error} />;
  if (id > 0 && !data) return <Loading />;
  const { category = "custom", window_days = 7, ...config } = t?.defaults ?? {};
  const preset: Preset | undefined = t && { category, window_days, config: { ...config, sections: t.is_system ? [] : t.sections } as Partial<ReportConfig>, title: "" };
  return <Panel title={t ? `From template: ${t.name}` : "Report configuration"} className="max-w-4xl"><ReportTabs formKey={id} preset={preset} subject={params.get("subject") ?? undefined} /></Panel>;
}
export default function Page() {
  return <Gate perm="reports.generate"><PageHeader title="Generate Report" description="The report is built from collected records in eight steps: collection, normalization, deduplication, correlation, evidence validation, analysis, generation and final validation." /><Suspense><View /></Suspense></Gate>;
}
