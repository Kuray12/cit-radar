"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { RotateCw } from "lucide-react";
import { useState } from "react";
import { Gate, useMe } from "@/components/shell/me";
import { Button, DataTable, Empty, ErrorNote, Loading, PageHeader, Pager, Panel, Select, Stat, StatusBadge } from "@/components/ui";
import { api, get } from "@/lib/api";
import { ago, dateTime, human, num } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Health, Page as Paged } from "@/lib/types";

interface Job { id: number; kind: string; status: string; attempts: number; max_attempts: number; error: string | null; created_at: string; finished_at: string | null }
function Jobs() {
  const { can } = useMe();
  const { run } = useAction("jobs");
  const [f, setF] = useState({ page: 1, status: "" });
  const { data } = useQuery({ queryKey: ["jobs", f], queryFn: () => get<Paged<Job>>("/system/jobs", f), placeholderData: (p) => p, refetchInterval: 5000 });
  return <Panel title={t("Background jobs")} action={<Select aria-label={t("Job status")} value={f.status} onChange={(e) => setF({ page: 1, status: e.target.value })}><option value="">{tx("Any status")}</option>{["queued", "running", "succeeded", "failed"].map((s) => <option key={s} value={s}>{human(s)}</option>)}</Select>}>{!data ? <Loading /> : !data.items.length ? <Empty title={t("No jobs")} /> : <><DataTable rows={data.items} rowKey={(j) => j.id} columns={[{ key: "i", head: t("Job"), cell: (j) => <>{human(j.kind)}<span className="ml-1.5 text-xs text-dim">#{j.id}</span></> }, { key: "s", head: t("Status"), cell: (j) => <StatusBadge value={j.status} /> }, { key: "a", head: t("Attempts"), right: true, cell: (j) => `${j.attempts}/${j.max_attempts}` }, { key: "c", head: t("Created"), cell: (j) => dateTime(j.created_at) }, { key: "f", head: t("Finished"), cell: (j) => dateTime(j.finished_at) }, { key: "e", head: t("Error"), className: "max-w-96 break-words", cell: (j) => j.error ?? "—" }, { key: "x", head: "", cell: (j) => j.status === "failed" && can("settings.manage") && <Button onClick={() => void run("r", () => api("POST", `/system/jobs/${j.id}/retry`), t("Job queued again"))}><RotateCw className="size-4" aria-hidden />{tx("Retry")}</Button> }]} /><Pager page={f.page} size={data.size} total={data.total} onPage={(page) => setF({ ...f, page })} /></>}</Panel>;
}
function View() {
  const { data: h, error } = useQuery({ queryKey: ["health"], queryFn: () => get<Health>("/system/health"), refetchInterval: 15_000 });
  if (error) return <ErrorNote error={error} />;
  if (!h) return <Loading rows={10} />;
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 2xl:grid-cols-6"><Stat label={t("Overall")} value={human(h.status)} note={h.problems.map(ts).join(", ")} /><Stat label="CPU" value={`${Math.round(h.resources.cpu_pct)}%`} /><Stat label={t("Memory")} value={`${Math.round(h.resources.memory_pct)}%`} /><Stat label={t("Storage")} value={`${Math.round(h.resources.storage_pct)}%`} /><Stat label={t("Queue")} value={num(h.queue.queued)} note={t("{0} running", num(h.queue.running))} /><Stat label={t("Failed jobs (24h)")} value={num(h.queue.failed_24h)} /></div>
      <Panel title={t("Services")}><DataTable rows={h.components} rowKey={(c) => c.name} columns={[{ key: "n", head: t("Service"), cell: (c) => ts(c.name) }, { key: "s", head: t("Status"), cell: (c) => <StatusBadge value={c.status} /> }, { key: "d", head: t("Details"), className: "break-words", cell: (c) => ts(c.detail) || "—" }, { key: "c", head: t("Last check"), className: "whitespace-nowrap", cell: (c) => <span title={dateTime(c.checked_at)}>{ago(c.checked_at)}</span> }]} /></Panel>
      <Jobs />
    </div>
  );
}
export default function Page() { return <Gate perm="system.read"><PageHeader title={t("System Health")} description={t("A service is healthy only when its check just succeeded or its heartbeat is fresh.")} /><View /></Gate>; }
