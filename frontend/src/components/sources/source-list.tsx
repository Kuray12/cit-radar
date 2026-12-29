"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { Plus, RefreshCw, Settings2 } from "lucide-react";
import { useState } from "react";
import { api, get } from "@/lib/api";
import { ago, dateTime, num } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Source } from "@/lib/types";
import { useMe } from "../shell/me";
import { Button, DataTable, Dialog, ErrorNote, Input, Loading, PageHeader, Select, Stat, StatusBadge, Switch } from "../ui";
import { CustomSourceForm, SourceDetail } from "./source-forms";

const AUTH: Record<string, string> = { not_required: t("Not required"), configured: t("Configured"), missing: t("Key required"), optional: t("Optional key") };
const every = (m: number) => (m % 1440 === 0 ? `${m / 1440} d` : m % 60 === 0 ? `${m / 60} h` : `${m} min`);

export function SourceList() {
  const { can } = useMe();
  const manage = can("sources.manage");
  const { busy, run } = useAction("sources");
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [picked, setPicked] = useState<number | null>(null);
  const [adding, setAdding] = useState(false);
  const { data, error, refetch } = useQuery({ queryKey: ["sources"], queryFn: () => get<{ items: Source[]; custom_kinds: Record<string, string> }>("/sources"), refetchInterval: 10_000 });
  const items = data?.items ?? [];
  const rows = items.filter((s) => (!status || s.status === status) && `${s.name} ${s.category} ${s.description}`.toLowerCase().includes(q.toLowerCase()));
  const count = (st: string) => items.filter((s) => s.status === st).length;
  const source = items.find((s) => s.id === picked);
  return (
    <>
      <PageHeader title={t("Intelligence Sources")} description={t("Every feed with its real connection state. A source is shown as connected only after a successful synchronization.")} actions={manage && <Button variant="primary" onClick={() => setAdding(true)}><Plus className="size-4" aria-hidden />{tx("Add source")}</Button>} />
      {data && <div className="mb-3 grid grid-cols-2 gap-3 lg:grid-cols-4"><Stat label={t("Connected")} value={count("connected")} /><Stat label={t("Credentials required")} value={count("credentials_required")} /><Stat label={t("Failing")} value={count("error")} /><Stat label={t("Records collected")} value={num(items.reduce((a, s) => a + s.record_count, 0))} /></div>}
      <section className="panel p-3">
        <div className="filters mb-2 flex flex-wrap gap-2"><Input type="search" aria-label={t("Search sources")} placeholder={t("Search")} className="max-w-72" value={q} onChange={(e) => setQ(e.target.value)} />
          <Select aria-label={t("Status")} value={status} onChange={(e) => setStatus(e.target.value)}><option value="">{tx("Any status")}</option><option value="connected">{tx("Connected")}</option><option value="credentials_required">{tx("Credentials required")}</option><option value="error">{tx("Failing")}</option><option value="never_synced">{tx("Not synchronized yet")}</option><option value="disabled">{tx("Disabled")}</option></Select></div>
        {error ? <ErrorNote error={error} retry={() => void refetch()} /> : !data ? <Loading rows={10} /> : (
          <DataTable rows={rows} rowKey={(s) => s.id} columns={[
            { key: "n", head: t("Source"), className: "min-w-52", cell: (s) => <><button type="button" onClick={() => setPicked(s.id)} className="text-left font-medium text-cyan hover:underline">{s.name}</button><div className="text-xs text-dim">{ts(s.description)}</div></> },
            { key: "c", head: t("Category"), cell: (s) => ts(s.category) },
            { key: "s", head: t("Status"), className: "max-w-64", cell: (s) => <><StatusBadge value={s.status} label={s.status === "never_synced" ? t("Not synchronized yet") : undefined} />{(s.setup_problem ?? s.last_error) && <div className="mt-1 line-clamp-2 text-xs text-soft" title={ts(s.setup_problem ?? s.last_error ?? "")}>{ts(s.setup_problem ?? s.last_error ?? "")}</div>}</> },
            { key: "a", head: t("Authentication"), cell: (s) => AUTH[s.auth_status] ?? s.auth_status },
            { key: "ok", head: t("Last success"), className: "whitespace-nowrap", cell: (s) => <span title={dateTime(s.last_success_at)}>{ago(s.last_success_at)}</span> }, { key: "bad", head: t("Last failure"), className: "whitespace-nowrap", cell: (s) => <span title={dateTime(s.last_failure_at)}>{ago(s.last_failure_at)}</span> },
            { key: "r", head: t("Records"), right: true, cell: (s) => num(s.record_count) }, { key: "p", head: t("Interval"), right: true, className: "whitespace-nowrap", cell: (s) => every(s.poll_minutes) },
            { key: "e", head: t("Enabled"), cell: (s) => <Switch checked={s.enabled} disabled={!manage || !!s.setup_problem} label={t("{0} enabled", s.name)} onChange={(enabled) => void run(`e${s.id}`, () => api("PATCH", `/sources/${s.id}`, { enabled }))} /> },
            { key: "x", head: "", cell: (s) => <span className="flex">{manage && <Button size="icon" variant="ghost" aria-label={t("Synchronize {0} now", s.name)} title={t("Synchronize now")} disabled={!!s.setup_problem || busy === `s${s.id}`} onClick={() => void run(`s${s.id}`, () => api("POST", `/sources/${s.id}/sync`), t("{0}: synchronization queued", s.name))}><RefreshCw className="size-4" /></Button>}<Button size="icon" variant="ghost" aria-label={t("Configure {0}", s.name)} title={t("Details and configuration")} onClick={() => setPicked(s.id)}><Settings2 className="size-4" /></Button></span> },
          ]} />
        )}
      </section>
      <Dialog open={!!source} onClose={() => setPicked(null)} title={source?.name ?? ""} description={ts(source?.description ?? "")} wide>{source && <SourceDetail key={source.id} source={source} onDeleted={() => setPicked(null)} />}</Dialog>
      <Dialog open={adding} onClose={() => setAdding(false)} title={t("Add an intelligence source")} description={t("The first synchronization starts within a minute.")} wide>{data && <CustomSourceForm kinds={data.custom_kinds} onDone={() => setAdding(false)} />}</Dialog>
    </>
  );
}
