"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Gate } from "@/components/shell/me";
import { DataTable, Empty, ErrorNote, Input, Loading, PageHeader, Pager, Select, StatusBadge } from "@/components/ui";
import { get } from "@/lib/api";
import { dateTime } from "@/lib/format";
import type { Page as Paged } from "@/lib/types";

interface Entry { id: number; created_at: string; username: string; action: string; target: string; outcome: string; detail: Record<string, unknown>; ip: string | null }
function View() {
  const [f, setF] = useState({ page: 1, action: "", username: "", outcome: "" });
  const { data, error } = useQuery({ queryKey: ["audit", f], queryFn: () => get<Paged<Entry>>("/audit", f), placeholderData: (p) => p });
  return (
    <section className="panel p-3">
      <div className="filters mb-2 flex flex-wrap gap-2"><Input className="max-w-56" aria-label={t("Action")} placeholder={t("Action, such as source")} value={f.action} onChange={(e) => setF({ ...f, action: e.target.value, page: 1 })} /><Input className="max-w-44" aria-label={t("User")} placeholder={t("User")} value={f.username} onChange={(e) => setF({ ...f, username: e.target.value, page: 1 })} /><Select aria-label={t("Outcome")} value={f.outcome} onChange={(e) => setF({ ...f, outcome: e.target.value, page: 1 })}><option value="">{tx("Any outcome")}</option><option value="success">{tx("Success")}</option><option value="failure">{tx("Failure")}</option><option value="denied">{tx("Denied")}</option></Select></div>
      {error ? <ErrorNote error={error} /> : !data ? <Loading rows={10} /> : !data.items.length ? <Empty title={t("No entries match")} /> : <><DataTable rows={data.items} rowKey={(a) => a.id} columns={[{ key: "t", head: t("Time"), className: "whitespace-nowrap", cell: (a) => dateTime(a.created_at) }, { key: "u", head: t("User"), cell: (a) => a.username || t("System") }, { key: "a", head: t("Action"), cell: (a) => a.action }, { key: "o", head: t("Target"), className: "break-all", cell: (a) => a.target || "—" }, { key: "s", head: t("Outcome"), cell: (a) => <StatusBadge value={a.outcome} /> }, { key: "i", head: t("IP address"), cell: (a) => a.ip ?? "—" }, { key: "d", head: t("Details"), className: "max-w-96", cell: (a) => Object.keys(a.detail).length ? <code className="font-mono text-[11px] break-all text-soft">{JSON.stringify(a.detail)}</code> : "—" }]} /><Pager page={f.page} size={data.size} total={data.total} onPage={(page) => setF({ ...f, page })} /></>}
    </section>
  );
}
export default function Page() { return <Gate perm="audit.read"><PageHeader title={t("Audit Logs")} description={t("Sign-ins, configuration changes, exports and refused actions.")} /><View /></Gate>; }
