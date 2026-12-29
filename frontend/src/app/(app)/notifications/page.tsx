"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { CheckCheck } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { useMe } from "@/components/shell/me";
import { Button, Empty, ErrorNote, Loading, PageHeader, Pager, Panel, Select, SeverityBadge, Switch } from "@/components/ui";
import { api, get } from "@/lib/api";
import { ago, cn, dateTime } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Note, Page as Paged } from "@/lib/types";

export default function Page() {
  const me = useMe();
  const { busy, run } = useAction("notes", "me");
  const [f, setF] = useState({ page: 1, category: "", unread: "" });
  const { data, error } = useQuery({ queryKey: ["notes", "list", f], queryFn: () => get<Paged<Note> & { unread: number; categories: Record<string, string> }>("/notifications", { ...f, unread: f.unread === "1" }), placeholderData: (p) => p });
  const prefs = me.notification_prefs;
  return (
    <>
      <PageHeader title={t("Notifications")} actions={<Button busy={busy === "all"} disabled={!data?.unread} onClick={() => void run("all", () => api("POST", "/notifications/read", { ids: null }), t("All marked as read"))}><CheckCheck className="size-4" aria-hidden />{tx("Mark all as read")}</Button>} />
      <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_340px]">
        <section className="panel p-3">
          <div className="filters mb-2 flex flex-wrap gap-2"><Select aria-label={t("Category")} value={f.category} onChange={(e) => setF({ ...f, category: e.target.value, page: 1 })}><option value="">{tx("Any category")}</option>{Object.entries(data?.categories ?? {}).map(([k, l]) => <option key={k} value={k}>{ts(l)}</option>)}</Select><Select aria-label={t("Read state")} value={f.unread} onChange={(e) => setF({ ...f, unread: e.target.value, page: 1 })}><option value="">{tx("Read and unread")}</option><option value="1">{tx("Unread only")}</option></Select></div>
          {error ? <ErrorNote error={error} /> : !data ? <Loading /> : !data.items.length ? <Empty title={t("No notifications")} /> : <>
            <ul className="divide-y divide-line/60">{data.items.map((n) => <li key={n.id}><Link href={n.link || "#"} onClick={() => { if (!n.read) void run("one", () => api("POST", "/notifications/read", { ids: [n.id] })); }} className={cn("flex gap-3 rounded px-2 py-2.5 hover:bg-panel-2/60", n.read && "opacity-65")}><SeverityBadge value={n.severity} /><span className="min-w-0 flex-1"><span className="block text-[13.5px] font-medium">{ts(n.title)}</span><span className="block text-[13px] break-words text-soft">{ts(n.body)}</span></span><span className="shrink-0 text-xs text-dim" title={dateTime(n.created_at)}>{ago(n.created_at)}</span></Link></li>)}</ul>
            <Pager page={f.page} size={data.size} total={data.total} onPage={(page) => setF({ ...f, page })} /></>}
        </section>
        <Panel title={t("Preferences")}><ul className="space-y-2.5">{Object.entries(data?.categories ?? {}).map(([k, l]) => <li key={k} className="flex items-center justify-between gap-3 text-[13px]">{ts(l)}<Switch label={ts(l)} checked={prefs[k] !== false} onChange={(on) => void run("pref", () => api("PATCH", "/auth/me", { notification_prefs: { ...prefs, [k]: on } }))} /></li>)}</ul></Panel>
      </div>
    </>
  );
}
