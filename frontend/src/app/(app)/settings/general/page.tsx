"use client";

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Gate } from "@/components/shell/me";
import { Button, ErrorNote, Field, Input, Loading, PageHeader, Panel } from "@/components/ui";
import { api, get } from "@/lib/api";
import { useAction } from "@/lib/hooks";

type Retention = Record<string, number>;
const FIELDS: [string, string, number, string?][] = [
  ["raw_records_days", "Original source records", 7, "The untouched source data behind each record"], ["phishing_days", "Phishing indicators", 7], ["ioc_days", "IOCs", 7], ["news_days", "News", 7], ["epss_history_days", "EPSS history", 7],
  ["logs_days", "Synchronization and job logs", 7], ["audit_days", "Audit logs and login history", 90], ["ai_logs_days", "AI usage logs", 31],
];
function Form({ initial }: { initial: Retention }) {
  const { busy, run } = useAction("settings");
  const [f, setF] = useState(initial);
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void run("save", () => api("PUT", "/settings/retention", f), "Retention saved"); }}>
      <div className="grid gap-4 sm:grid-cols-2">{FIELDS.map(([k, label, min, hint]) => <Field key={k} label={`${label} (days)`} hint={hint}>{(id) => <Input id={id} type="number" required min={min} max={3650} value={f[k] ?? ""} onChange={(e) => setF({ ...f, [k]: Number(e.target.value) })} />}</Field>)}</div>
      <Button type="submit" variant="primary" busy={busy === "save"}>Save</Button>
    </form>
  );
}
function View() {
  const { data, error } = useQuery({ queryKey: ["settings", "retention"], queryFn: () => get<Retention>("/settings/retention") });
  return <Panel title="Data retention" className="max-w-3xl"><p className="mb-4 text-[13px] text-soft">Older data is deleted once a day. CVEs, actors, campaigns, incidents and reports are kept.</p>{error ? <ErrorNote error={error} /> : !data ? <Loading /> : <Form initial={data} />}</Panel>;
}
export default function Page() { return <Gate perm="settings.manage"><PageHeader title="General" description="Times are stored in UTC and shown in your browser's time zone." /><View /></Gate>; }
