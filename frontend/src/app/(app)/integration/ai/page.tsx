"use client";

import { useQuery } from "@tanstack/react-query";
import { Models } from "@/components/ai/models";
import { Providers } from "@/components/ai/providers";
import { ModelRouting, RagSettings } from "@/components/ai/settings-forms";
import { Gate, useMe } from "@/components/shell/me";
import { DataTable, Empty, Loading, PageHeader, Panel, StatusBadge } from "@/components/ui";
import { get } from "@/lib/api";
import { dateTime } from "@/lib/format";
import type { Page as Paged } from "@/lib/types";

interface Entry { id: number; created_at: string; username: string; action: string; target: string; outcome: string }
function Logs() {
  const { data } = useQuery({ queryKey: ["audit", "ai"], queryFn: () => get<Paged<Entry>>("/audit", { action: "ai.", size: 15 }) });
  return <Panel title="Integration log">{!data ? <Loading rows={3} /> : !data.items.length ? <Empty title="No changes yet" /> : <DataTable rows={data.items} rowKey={(a) => a.id} columns={[{ key: "t", head: "Time", cell: (a) => dateTime(a.created_at) }, { key: "u", head: "User", cell: (a) => a.username }, { key: "a", head: "Action", cell: (a) => a.action }, { key: "o", head: "Target", cell: (a) => a.target || "—" }, { key: "s", head: "Outcome", cell: (a) => <StatusBadge value={a.outcome} /> }]} />}</Panel>;
}
function View() {
  const { can } = useMe();
  return <div className="space-y-3"><Providers /><Models /><div className="grid gap-3 xl:grid-cols-2"><ModelRouting /><RagSettings /></div>{can("audit.read") && <Logs />}</div>;
}
export default function Page() { return <Gate perm="ai.settings.read"><PageHeader title="AI Integration" description="Connect Ollama, OpenAI or any OpenAI-compatible endpoint, choose models and configure retrieval." /><View /></Gate>; }
