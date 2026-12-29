"use client";

import { useQuery } from "@tanstack/react-query";
import { Paperclip } from "lucide-react";
import { useRef, useState } from "react";
import { api, get, upload, url } from "@/lib/api";
import { dateTime, day } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import { t, tx } from "@/lib/i18n";
import type { AlertEvent, AssetAlert } from "@/lib/types";
import { Badge, Button, Dialog, ErrorNote, Field, Input, Loading, Select, SeverityBadge, Textarea, TextLink } from "../ui";
import { reason, StateBadge } from "./alert-parts";

const STATUS: Record<string, string> = { open: t("New"), acknowledged: t("Acknowledged"), resolved: t("Resolved") };
export const RESOLUTION: Record<string, string> = { fixed: t("Fixed"), mitigated: t("Mitigated"), accepted: t("Risk accepted"), not_applicable: t("Not applicable") };
export const useAssignees = () => useQuery({ queryKey: ["assignees"], queryFn: () => get<{ id: number; username: string }[]>("/asset-alerts/assignees"), staleTime: 300_000 }).data;

type Detail = AssetAlert & { events: AlertEvent[] };

function said(e: AlertEvent): string {
  const d = e.detail;
  return [d.status && t("Status: {0}", STATUS[d.status]) + (d.resolution ? ` (${RESOLUTION[d.resolution]})` : ""), d.assignee !== undefined && (d.assignee ? t("Assigned to {0}", d.assignee) : t("Nobody assigned")), d.due_at && t("Deadline: {0}", day(d.due_at))].filter(Boolean).join(". ");
}

function Form({ a }: { a: Detail }) {
  const { busy, run } = useAction("asset-alerts", "customers");
  const people = useAssignees();
  const file = useRef<HTMLInputElement>(null);
  const [f, setF] = useState({ status: a.status as string, resolution: a.resolution || "fixed", assigned_to: a.assigned_to ?? 0, due: a.due_at?.slice(0, 10) ?? "", note: "" });
  const save = () => run("save", () => api("POST", "/asset-alerts/update", {
    ids: [a.id], note: f.note, assigned_to: f.assigned_to, ...(f.status !== a.status || f.status === "resolved" ? { status: f.status, resolution: f.status === "resolved" ? f.resolution : "" } : {}),
    ...(f.due && f.due !== a.due_at?.slice(0, 10) ? { due_at: `${f.due}T23:59:00+07:00` } : {}),
  }), t("Alert saved")).then((ok) => { if (ok) setF((x) => ({ ...x, note: "" })); });
  return (
    <form className="space-y-3 rounded border border-line p-3" onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={t("Status")}>{(id) => <Select id={id} className="w-full" value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}>{Object.entries(STATUS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>}</Field>
        {f.status === "resolved" ? <Field label={t("Result")}>{(id) => <Select id={id} className="w-full" value={f.resolution} onChange={(e) => setF({ ...f, resolution: e.target.value })}>{Object.entries(RESOLUTION).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>}</Field>
          : <Field label={t("Deadline")}>{(id) => <Input id={id} type="date" value={f.due} onChange={(e) => setF({ ...f, due: e.target.value })} />}</Field>}
        <Field label={t("Person in charge")}>{(id) => <Select id={id} className="w-full" value={f.assigned_to} onChange={(e) => setF({ ...f, assigned_to: Number(e.target.value) })}><option value={0}>{tx("Nobody")}</option>{people?.map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}</Select>}</Field>
      </div>
      <Field label={t("Note (optional)")}>{(id) => <Textarea id={id} rows={2} maxLength={4000} value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} />}</Field>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" variant="primary" busy={busy === "save"}>{tx("Save")}</Button>
        <input ref={file} type="file" className="hidden" accept=".png,.jpg,.jpeg,.pdf,.txt,.log" aria-label={t("Attach proof")} onChange={(e) => { const x = e.target.files?.[0]; e.target.value = ""; if (x) void run("file", () => upload(`/asset-alerts/${a.id}/files`, x), t("File attached")); }} />
        <Button busy={busy === "file"} onClick={() => file.current?.click()}><Paperclip className="size-4" aria-hidden />{tx("Attach proof")}</Button>
        <span className="text-xs text-dim">{tx("PNG, JPG, PDF, TXT or LOG, at most 2 MB")}</span>
      </div>
    </form>
  );
}

export function AlertDialog({ id, manage, onClose }: { id: number; manage: boolean; onClose: () => void }) {
  const { data: a, error } = useQuery({ queryKey: ["asset-alerts", "one", id], queryFn: () => get<Detail>(`/asset-alerts/${id}`) });
  return (
    <Dialog open onClose={onClose} title={a?.title ?? t("Alert")} wide>
      {error ? <ErrorNote error={error} /> : !a ? <Loading /> : <div className="space-y-4 text-[13px]">
        <div className="space-y-1.5">
          <p className="flex flex-wrap items-center gap-2"><SeverityBadge value={a.severity} /><StateBadge value={a.state} />{a.is_kev && <Badge color="var(--color-critical)">KEV</Badge>}{a.overdue && <Badge color="var(--color-critical)">{tx("Overdue")}</Badge>}<TextLink href={a.path}>{tx("Open details")}</TextLink></p>
          <p className="font-medium">{[a.customer, a.asset, a.version].filter(Boolean).join(", ")}</p>
          <p className="text-soft">{reason(a)}</p>
          {!!a.detail.fixed?.length && <p className="text-healthy">{tx("Fixed in {0}", a.detail.fixed.join(", "))}</p>}
        </div>
        {manage && <Form key={`${a.status}${a.assigned_to}${a.due_at}${a.resolution}`} a={a} />}
        <section><h3 className="mb-2 text-sm font-medium">{tx("History")}</h3>
          {!a.events.length ? <p className="text-dim">{tx("Nothing has been recorded yet.")}</p> : <ol className="max-h-72 space-y-3 overflow-y-auto">{a.events.map((e) => (
            <li key={e.id} className="border-l-2 border-line-2 pl-3"><p className="text-xs text-dim">{e.username}, {dateTime(e.created_at)}</p>
              {e.kind === "file" ? <a className="text-cyan hover:underline" href={url(`/asset-alerts/${a.id}/files/${e.id}`)}>{e.filename}</a> : <p>{said(e)}</p>}{e.body && <p className="break-words whitespace-pre-wrap text-soft">{e.body}</p>}</li>))}</ol>}</section>
      </div>}
    </Dialog>
  );
}
