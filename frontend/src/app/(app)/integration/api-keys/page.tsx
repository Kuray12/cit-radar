"use client";

import { useQuery } from "@tanstack/react-query";
import { Copy, Plus } from "lucide-react";
import { useState } from "react";
import { useToast } from "@/components/providers";
import { Gate } from "@/components/shell/me";
import { Button, Check, DataTable, Dialog, Empty, ErrorNote, Field, Input, Loading, PageHeader, Panel, Select, StatusBadge } from "@/components/ui";
import { api, get } from "@/lib/api";
import { ago, day } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import { t, ts, tx } from "@/lib/i18n";

interface Key { id: number; name: string; hint: string; permissions: string[]; created_by: string | null; created_at: string; expires_at: string | null; last_used_at: string | null; last_used_ip: string | null; status: string }

function Form({ permissions, onMade }: { permissions: Record<string, string>; onMade: (key: string) => void }) {
  const { busy, run } = useAction("api-keys");
  const [f, setF] = useState({ name: "", permissions: ["intel.read"], expires_days: "365" });
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); let key = ""; void run("save", async () => { key = (await api<{ key: string }>("POST", "/api-keys", { ...f, expires_days: Number(f.expires_days) || null })).key; }).then((ok) => { if (ok) onMade(key); }); }}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("Name")} hint={t("The tool that uses the key")}>{(id) => <Input id={id} required minLength={2} maxLength={80} placeholder="Wazuh" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
        <Field label={t("Valid for")}>{(id) => <Select id={id} className="w-full" value={f.expires_days} onChange={(e) => setF({ ...f, expires_days: e.target.value })}>{[30, 90, 180, 365].map((d) => <option key={d} value={d}>{t("{0} days", d)}</option>)}<option value="">{tx("No expiry")}</option></Select>}</Field>
      </div>
      <fieldset><legend className="mb-1.5 text-[13px] text-soft">{tx("The key may")}</legend><div className="space-y-1.5">{Object.entries(permissions).map(([k, l]) => <Check key={k} checked={f.permissions.includes(k)} onChange={(on) => setF({ ...f, permissions: on ? [...f.permissions, k] : f.permissions.filter((x) => x !== k) })}>{ts(l)}</Check>)}</div></fieldset>
      <Button type="submit" variant="primary" busy={busy === "save"} disabled={!f.permissions.length}>{tx("Create key")}</Button>
    </form>
  );
}

function View() {
  const toast = useToast();
  const { run } = useAction("api-keys");
  const { data, error } = useQuery({ queryKey: ["api-keys"], queryFn: () => get<{ permissions: Record<string, string>; items: Key[] }>("/api-keys") });
  const [open, setOpen] = useState(false);
  const [made, setMade] = useState("");
  const close = () => { setOpen(false); setMade(""); };
  const example = `curl -H "X-API-Key: ${made || "crk_..."}" "${typeof location === "undefined" ? "" : location.origin}/api/v1/intel/iocs?size=50"`;
  const copy = () => { const done = () => toast(t("Copied")); if (navigator.clipboard) void navigator.clipboard.writeText(made).then(done); else { const el = document.getElementById("new-key") as HTMLInputElement; el.select(); document.execCommand("copy"); done(); } };
  return (
    <div className="space-y-3">
      <Panel title={t("Keys")} action={<Button variant="primary" onClick={() => setOpen(true)}><Plus className="size-4" aria-hidden />{tx("New key")}</Button>}>
        {error ? <ErrorNote error={error} /> : !data ? <Loading /> : !data.items.length ? <Empty title={t("No API key yet")}>{tx("Create one for a SIEM, SOAR or script that reads from CIT RADAR.")}</Empty> : (
          <DataTable rows={data.items} rowKey={(k) => k.id} columns={[
            { key: "n", head: t("Name"), cell: (k) => <><span className="font-medium">{k.name}</span><div className="font-mono text-xs text-dim">{k.hint}</div></> }, { key: "p", head: t("Permissions"), cell: (k) => k.permissions.map((x) => ts(data.permissions[x] ?? x)).join(", ") },
            { key: "u", head: t("Last used"), cell: (k) => <span className="whitespace-nowrap">{k.last_used_at ? ago(k.last_used_at) : t("Never")}{k.last_used_ip && <div className="text-xs text-dim">{k.last_used_ip}</div>}</span> },
            { key: "e", head: t("Expires"), cell: (k) => <span className="whitespace-nowrap">{k.expires_at ? day(k.expires_at) : t("No expiry")}</span> }, { key: "s", head: t("Status"), cell: (k) => <StatusBadge value={k.status} /> },
            { key: "c", head: t("Created by"), cell: (k) => <>{k.created_by}<div className="text-xs whitespace-nowrap text-dim">{day(k.created_at)}</div></> },
            { key: "a", head: "", cell: (k) => k.status !== "revoked" && <Button onClick={() => { if (confirm(t("Revoke \"{0}\"? Tools that use this key lose access at once.", k.name))) void run("del", () => api("DELETE", `/api-keys/${k.id}`), t("Key revoked")); }}>{tx("Revoke")}</Button> }]} />
        )}
      </Panel>
      <Panel title={t("How to use a key")}><div className="space-y-2 text-[13px] text-soft"><p>{tx("Send it in the header X-API-Key, or as a Bearer token. A key can make 120 requests a minute.")}</p><pre className="overflow-x-auto rounded border border-line bg-panel-2 p-3 text-xs text-ink">{example.replace(made || "crk_...", "crk_...")}</pre><p><a className="text-cyan hover:underline" href="/api/docs" target="_blank" rel="noreferrer">{tx("API documentation")}</a></p></div></Panel>
      <Dialog open={open} onClose={close} title={made ? t("Your new API key") : t("New API key")} wide>
        {made ? <div className="space-y-4"><p className="text-[13px] text-medium">{tx("Copy the key now. It is shown only this once.")}</p><div className="flex gap-2"><Input id="new-key" readOnly aria-label={t("API key")} className="font-mono" value={made} onFocus={(e) => e.target.select()} /><Button variant="primary" onClick={copy}><Copy className="size-4" aria-hidden />{tx("Copy")}</Button></div><Button onClick={close}>{tx("Done")}</Button></div>
          : data && <Form permissions={data.permissions} onMade={setMade} />}
      </Dialog>
    </div>
  );
}
export default function Page() { return <Gate perm="settings.manage"><PageHeader title={t("API Keys")} description={t("Let other tools read from CIT RADAR without a user password.")} /><View /></Gate>; }
