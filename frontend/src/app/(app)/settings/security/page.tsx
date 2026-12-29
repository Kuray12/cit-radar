"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Gate, useMe } from "@/components/shell/me";
import { Button, Check, DataTable, ErrorNote, Field, Input, Loading, PageHeader, Pager, Panel, StatusBadge } from "@/components/ui";
import { api, get } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Page as Paged } from "@/lib/types";

interface Policy { password_min_length: number; password_require_mixed: boolean; lockout_threshold: number; lockout_minutes: number; require_mfa_for_admins: boolean }
function Form({ initial }: { initial: Policy }) {
  const { busy, run } = useAction("settings");
  const [f, setF] = useState(initial);
  const number = (k: "password_min_length" | "lockout_threshold" | "lockout_minutes", label: string, min: number, max: number) => <Field label={label}>{(id) => <Input id={id} type="number" required min={min} max={max} value={f[k]} onChange={(e) => setF({ ...f, [k]: Number(e.target.value) })} />}</Field>;
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void run("save", () => api("PUT", "/settings/security", f), t("Security policy saved")); }}>
      <div className="grid gap-4 sm:grid-cols-3">{number("password_min_length", t("Minimum password length"), 8, 64)}{number("lockout_threshold", t("Failed sign-ins before lockout"), 3, 20)}{number("lockout_minutes", t("Lockout in minutes"), 1, 1440)}</div>
      <Check checked={f.password_require_mixed} onChange={(v) => setF({ ...f, password_require_mixed: v })}>{tx("Passwords need upper case, lower case and a digit")}</Check>
      <Check checked={f.require_mfa_for_admins} onChange={(v) => setF({ ...f, require_mfa_for_admins: v })}>{tx("Super Admins and Administrators must use MFA")}</Check>
      <Button type="submit" variant="primary" busy={busy === "save"}>{tx("Save")}</Button>
    </form>
  );
}
interface Login { id: number; created_at: string; identifier: string; outcome: string; ip: string | null; user_agent: string }
function History() {
  const [page, setPage] = useState(1);
  const { data } = useQuery({ queryKey: ["logins", page], queryFn: () => get<Paged<Login>>("/login-history", { page, size: 20 }), placeholderData: (p) => p });
  return <Panel title={t("Login history")}>{!data ? <Loading /> : <><DataTable rows={data.items} rowKey={(r) => r.id} columns={[{ key: "t", head: t("Time"), className: "whitespace-nowrap", cell: (r) => dateTime(r.created_at) }, { key: "u", head: t("Identifier"), cell: (r) => r.identifier }, { key: "o", head: t("Result"), cell: (r) => <StatusBadge value={r.outcome === "success" ? "success" : "failure"} label={r.outcome.replaceAll("_", " ")} /> }, { key: "i", head: t("IP address"), cell: (r) => r.ip ?? "—" }, { key: "b", head: t("Browser"), className: "max-w-80", cell: (r) => <span className="line-clamp-1" title={r.user_agent}>{r.user_agent}</span> }]} /><Pager page={page} size={20} total={data.total} onPage={setPage} /></>}</Panel>;
}
function View() {
  const { can } = useMe();
  const { data, error } = useQuery({ queryKey: ["settings", "security"], queryFn: () => get<Policy>("/settings/security") });
  return <div className="space-y-3"><Panel title={t("Password and sign-in policy")} className="max-w-4xl">{error ? <ErrorNote error={error} /> : !data ? <Loading /> : <Form initial={data} />}</Panel>{can("audit.read") && <History />}</div>;
}
export default function Page() { return <Gate perm="settings.manage"><PageHeader title={t("Security")} description={t("Policies that apply to every account.")} /><View /></Gate>; }
