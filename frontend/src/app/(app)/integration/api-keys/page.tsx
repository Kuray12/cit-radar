"use client";

import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, Plus, Trash2, X } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { Gate } from "@/components/shell/me";
import { Button, Check, DataTable, Dialog, Empty, ErrorNote, Field, Input, Loading, PageHeader, Panel, Select, StatusBadge } from "@/components/ui";
import { CopyButton } from "@/components/ui/copy";
import { api, get } from "@/lib/api";
import { ago, day } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import { t, ts, tx } from "@/lib/i18n";

interface Key { id: number; name: string; hint: string; permissions: string[]; created_by: string | null; created_at: string; expires_at: string | null; last_used_at: string | null; last_used_ip: string | null; status: string }

interface Made { key: string; name: string }

function Form({ permissions, onMade }: { permissions: Record<string, string>; onMade: (made: Made) => void }) {
  const { busy, run } = useAction("api-keys");
  const [f, setF] = useState({ name: "", permissions: ["intel.read"], expires_days: "365" });
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); let key = ""; void run("save", async () => { key = (await api<{ key: string }>("POST", "/api-keys", { ...f, expires_days: Number(f.expires_days) || null })).key; }).then((ok) => { if (ok) onMade({ key, name: f.name.trim() }); }); }}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("Name")} hint={t("The tool that uses the key")}>{(id) => <Input id={id} required minLength={2} maxLength={80} placeholder="Wazuh" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
        <Field label={t("Valid for")}>{(id) => <Select id={id} className="w-full" value={f.expires_days} onChange={(e) => setF({ ...f, expires_days: e.target.value })}>{[30, 90, 180, 365].map((d) => <option key={d} value={d}>{t("{0} days", d)}</option>)}<option value="">{tx("No expiry")}</option></Select>}</Field>
      </div>
      <fieldset><legend className="mb-1.5 text-[13px] text-soft">{tx("The key may")}</legend><div className="space-y-1.5">{Object.entries(permissions).map(([k, l]) => <Check key={k} checked={f.permissions.includes(k)} onChange={(on) => setF({ ...f, permissions: on ? [...f.permissions, k] : f.permissions.filter((x) => x !== k) })}>{ts(l)}</Check>)}</div></fieldset>
      <Button type="submit" variant="primary" busy={busy === "save"} disabled={!f.permissions.length}>{tx("Create key")}</Button>
    </form>
  );
}

/** The only moment the key is visible. The guide opens in a new tab, because leaving this page would lose the key. */
function Created({ made, onClose }: { made: Made; onClose: () => void }) {
  return (
    <section role="status" className="relative rounded border border-healthy/50 bg-healthy/10 p-4 pr-12">
      <h2 className="flex items-center gap-2 text-[15px] font-medium text-healthy"><CheckCircle2 className="size-5" aria-hidden />{tx("API key created")}</h2>
      <p className="mt-1 text-[13px] text-soft">{tx("Copy it now. This key will not be shown again.")}</p>
      <div className="mt-3 flex overflow-hidden rounded border border-line-2 bg-panel-2">
        <input readOnly aria-label={t("API key")} className="min-w-0 flex-1 bg-transparent px-3 py-2.5 font-mono text-sm text-ink outline-none" value={made.key} onFocus={(e) => e.target.select()} />
        <CopyButton text={made.key} label={t("Copy the API key")} className="border-l border-line-2 px-4" />
      </div>
      <p className="mt-3 text-[13px] text-soft">{tx("Label:")} <span className="font-medium text-ink">{made.name}</span></p>
      <Link href="/docs/quickstart" target="_blank" className="mt-2 inline-block text-[13px] text-cyan underline underline-offset-4">{tx("Open quickstart")}</Link>
      <button type="button" aria-label={t("Close")} onClick={onClose} className="absolute top-3 right-3 rounded p-1.5 text-soft hover:text-ink"><X className="size-4" /></button>
    </section>
  );
}

function View() {
  const { run } = useAction("api-keys");
  const { data, error } = useQuery({ queryKey: ["api-keys"], queryFn: () => get<{ permissions: Record<string, string>; items: Key[] }>("/api-keys") });
  const [open, setOpen] = useState(false);
  const [made, setMade] = useState<Made | null>(null);
  const onDeleted = (k: Key) => { if (made?.key.endsWith(k.hint.slice(-4))) setMade(null); };
  return (
    <div className="space-y-3">
      {made && <Created made={made} onClose={() => setMade(null)} />}
      <Panel title={t("Keys")} action={<Button variant="primary" onClick={() => setOpen(true)}><Plus className="size-4" aria-hidden />{tx("New key")}</Button>}>
        {error ? <ErrorNote error={error} /> : !data ? <Loading /> : !data.items.length ? <Empty title={t("No API key yet")}>{tx("Create one for a SIEM, SOAR or script that reads from CIT RADAR.")}</Empty> : (
          <DataTable rows={data.items} rowKey={(k) => k.id} columns={[
            { key: "n", head: t("Name"), cell: (k) => <><span className="font-medium">{k.name}</span><div className="font-mono text-xs text-dim">{k.hint}</div></> }, { key: "p", head: t("Permissions"), cell: (k) => k.permissions.map((x) => ts(data.permissions[x] ?? x)).join(", ") },
            { key: "u", head: t("Last used"), cell: (k) => <span className="whitespace-nowrap">{k.last_used_at ? ago(k.last_used_at) : t("Never")}{k.last_used_ip && <div className="text-xs text-dim">{k.last_used_ip}</div>}</span> },
            { key: "e", head: t("Expires"), cell: (k) => <span className="whitespace-nowrap">{k.expires_at ? day(k.expires_at) : t("No expiry")}</span> }, { key: "s", head: t("Status"), cell: (k) => <StatusBadge value={k.status} /> },
            { key: "c", head: t("Created by"), cell: (k) => <>{k.created_by}<div className="text-xs whitespace-nowrap text-dim">{day(k.created_at)}</div></> },
            { key: "a", head: "", cell: (k) => <span className="flex items-center justify-end gap-1">{k.status !== "revoked" && <Button onClick={() => { if (confirm(t("Revoke \"{0}\"? Tools that use this key lose access at once.", k.name))) void run("del", () => api("POST", `/api-keys/${k.id}/revoke`), t("Key revoked")); }}>{tx("Revoke")}</Button>}
              <Button size="icon" variant="ghost" title={t("Delete")} aria-label={t("Delete {0}", k.name)} onClick={() => { if (confirm(t("Delete \"{0}\"? It disappears from this list, and tools that use it lose access at once.", k.name))) void run("del", () => api("DELETE", `/api-keys/${k.id}`), t("Key deleted")).then((ok) => { if (ok) onDeleted(k); }); }}><Trash2 className="size-4" /></Button></span> }]} />
        )}
      </Panel>
      <Panel title={t("How to use a key")}><p className="text-[13px] text-soft">{tx("Send it in the header X-API-Key, or as a Bearer token. A key can make 120 requests a minute.")} <Link href="/docs/quickstart" className="text-cyan hover:underline">{tx("Open quickstart")}</Link></p></Panel>
      <Dialog open={open} onClose={() => setOpen(false)} title={t("New API key")} wide>{data && <Form permissions={data.permissions} onMade={(m) => { setMade(m); setOpen(false); window.scrollTo({ top: 0 }); }} />}</Dialog>
    </div>
  );
}
export default function Page() { return <Gate perm="integration.manage"><PageHeader title={t("API Keys")} description={t("Let other tools read from CIT RADAR without a user password.")} /><View /></Gate>; }
