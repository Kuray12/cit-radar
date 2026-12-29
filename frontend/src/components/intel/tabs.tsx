"use client";

import { useRouter, useSearchParams, usePathname } from "next/navigation";
import { PageHeader, Tabs } from "../ui";
import { ModuleList } from "./list";

export function ModuleTabs({ title, description, tabs }: { title: string; description: string; tabs: [key: string, label: string, module: string][] }) {
  const router = useRouter();
  const path = usePathname();
  const tab = useSearchParams().get("tab");
  const active = tabs.find(([k]) => k === tab) ?? tabs[0];
  if (!active) return null;
  return (
    <>
      <PageHeader title={title} description={description} />
      <Tabs label={title} tabs={tabs.map(([k, l]) => [k, l] as const)} value={active[0]} onChange={(k) => router.replace(k === tabs[0]?.[0] ? path : `${path}?tab=${k}`)} />
      <ModuleList key={active[2]} module={active[2]} embedded />
    </>
  );
}
