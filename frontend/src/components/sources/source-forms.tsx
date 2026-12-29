"use client";

import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, PlugZap, RefreshCw, Trash2, XCircle } from "lucide-react";
import { useState } from "react";
import { api, get } from "@/lib/api";
import { dateTime, human, num, safeUrl } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Page, Source } from "@/lib/types";
import { useMe } from "../shell/me";
import { Button, Check, DataTable, Empty, ExtLink, Field, Input, KV, Loading, Pager, Select, StatusBadge, Tabs } from "../ui";

interface Log { id: number; started_at: string; finished_at: string | null; trigger: string; status: string; created_count: number; updated_count: number; unchanged_count: number; rejected_count: number; error: string | null }
type Config = Record<string, string | boolean>;
/** Where to get the key of a source. */
const KEY_HELP: Record<string, [string, string?]> = {
  opencti: ["In OpenCTI: Profile, API access, Generate token. Copy it when it is shown, because the list only has a masked version."],
  misp: ["In MISP: My Profile, Auth keys, Add authentication key. Copy it when it is shown."],
  urlhaus: ["Free Auth-Key. One key works for URLhaus, ThreatFox and MalwareBazaar.", "https://auth.abuse.ch/"], threatfox: ["Free Auth-Key. One key works for URLhaus, ThreatFox and MalwareBazaar.", "https://auth.abuse.ch/"], bazaar: ["Free Auth-Key. One key works for URLhaus, ThreatFox and MalwareBazaar.", "https://auth.abuse.ch/"],
  otx: ["OTX Key in the settings of your account.", "https://otx.alienvault.com/settings"], abuseipdb: ["API key of your account.", "https://www.abuseipdb.com/account/api"], virustotal: ["API key of your account.", "https://www.virustotal.com/gui/my-apikey"],
  nvd: ["Optional and free. Makes synchronization faster.", "https://nvd.nist.gov/developers/request-an-api-key"], ghsa: ["Optional. A token without any permission is enough.", "https://github.com/settings/tokens"],
};
const TLS_KINDS = ["misp", "opencti", "taxii"];

interface TestResult { ok: boolean; error?: string; [k: string]: unknown }

function ConfigFields({ kind, value, onChange }: { kind: string; value: Config; onChange: (v: Config) => void }) {
  const text = (k: string, label: string, hint?: string) => <Field key={k} label={label} hint={hint}>{(id) => <Input id={id} value={String(value[k] ?? "")} onChange={(e) => onChange({ ...value, [k]: e.target.value })} />}</Field>;
  if (kind === "generic") return (
    <div className="grid gap-4 sm:grid-cols-2">
      <Field label="Format">{(id) => <Select id={id} className="w-full" value={String(value.format ?? "json")} onChange={(e) => onChange({ ...value, format: e.target.value })}><option value="json">JSON</option><option value="csv">CSV</option></Select>}</Field>
      <Field label="Stored as">{(id) => <Select id={id} className="w-full" value={String(value.entity ?? "ioc")} onChange={(e) => onChange({ ...value, entity: e.target.value })}><option value="ioc">IOC</option><option value="phishing">Phishing indicator</option></Select>}</Field>
      {text("root", "List location", "Dotted path to the list in JSON. Empty if the document is a list")}{text("value_field", "Indicator field", "Column or key that holds the indicator")}{text("date_field", "Date field")}{text("malware_field", "Malware field")}{text("auth_header", "Key header", "Header that carries the API key, for example X-Api-Key")}
    </div>
  );
  if (TLS_KINDS.includes(kind)) return <Check checked={value.verify_tls !== false} onChange={(v) => onChange({ ...value, verify_tls: v })}>Verify the TLS certificate</Check>;
  return null;
}

export function CustomSourceForm({ kinds, onDone }: { kinds: Record<string, string>; onDone: () => void }) {
  const { busy, run } = useAction("sources");
  const [f, setF] = useState({ name: "", kind: "rss", endpoint: "", api_key: "", poll_minutes: 60 });
  const [config, setConfig] = useState<Config>({});
  const needs = f.kind === "misp" || f.kind === "opencti";
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); const clean = Object.fromEntries(Object.entries(f.kind === "generic" ? { format: "json", entity: "ioc", ...config } : config).filter(([, v]) => v !== "")); void run("add", () => api("POST", "/sources", { ...f, api_key: f.api_key || null, config: clean }), "Source added").then((ok) => { if (ok) onDone(); }); }}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Name">{(id) => <Input id={id} required minLength={2} maxLength={80} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
        <Field label="Type">{(id) => <Select id={id} className="w-full" value={f.kind} onChange={(e) => { setF({ ...f, kind: e.target.value }); setConfig({}); }}>{Object.entries(kinds).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>}</Field>
      </div>
      <Field label="Endpoint" hint={f.kind === "taxii" ? "Address of the collection, ending in /collections/{id}/" : "Private addresses must first be allowed by the server administrator"}>{(id) => <Input id={id} type="url" required value={f.endpoint} onChange={(e) => setF({ ...f, endpoint: e.target.value })} />}</Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={needs ? "API key" : "API key (optional)"} hint="Encrypted on the server and never shown again">{(id) => <Input id={id} type="password" autoComplete="off" required={needs} value={f.api_key} onChange={(e) => setF({ ...f, api_key: e.target.value })} />}</Field>
        <Field label="Interval in minutes">{(id) => <Input id={id} type="number" min={10} max={43200} value={f.poll_minutes} onChange={(e) => setF({ ...f, poll_minutes: Number(e.target.value) })} />}</Field>
      </div>
      <ConfigFields kind={f.kind} value={config} onChange={setConfig} />
      <Button type="submit" variant="primary" busy={busy === "add"}>Add source</Button>
    </form>
  );
}

function History({ id }: { id: number }) {
  const [page, setPage] = useState(1);
  const { data } = useQuery({ queryKey: ["sources", "logs", id, page], queryFn: () => get<Page<Log>>(`/sources/${id}/logs`, { page, size: 10 }), refetchInterval: 5000 });
  if (!data) return <Loading />;
  if (!data.total) return <Empty title="Not synchronized yet" />;
  return (
    <>
      <DataTable rows={data.items} rowKey={(l) => l.id} columns={[
        { key: "t", head: "Started", className: "whitespace-nowrap", cell: (l) => dateTime(l.started_at) }, { key: "d", head: "Duration", right: true, cell: (l) => (l.finished_at ? `${((+new Date(l.finished_at) - +new Date(l.started_at)) / 1000).toFixed(1)} s` : "—") }, { key: "g", head: "Trigger", cell: (l) => human(l.trigger) },
        { key: "s", head: "Result", cell: (l) => <><StatusBadge value={l.status} />{l.error && <div className="mt-1 max-w-64 text-xs break-words text-soft">{l.error}</div>}</> }, { key: "c", head: "New", right: true, cell: (l) => num(l.created_count) }, { key: "u", head: "Updated", right: true, cell: (l) => num(l.updated_count) }, { key: "n", head: "Unchanged", right: true, cell: (l) => num(l.unchanged_count) }, { key: "r", head: "Rejected", right: true, cell: (l) => num(l.rejected_count) }]} />
      <Pager page={page} size={10} total={data.total} onPage={setPage} />
    </>
  );
}

export function SourceDetail({ source: s, onDeleted }: { source: Source; onDeleted: () => void }) {
  const { can } = useMe();
  const manage = can("sources.manage");
  const { busy, run } = useAction("sources");
  const [tab, setTab] = useState<"config" | "history">("config");
  const [endpoint, setEndpoint] = useState(s.endpoint);
  const [key, setKey] = useState("");
  const [poll, setPoll] = useState(s.poll_minutes);
  const [config, setConfig] = useState<Config>(s.config);
  const [result, setResult] = useState<TestResult | null>(null);
  const help = KEY_HELP[s.kind];
  const configurable = s.is_custom || TLS_KINDS.includes(s.kind);
  // One step for the user: store, try it for real, and start only when the source answered.
  const save = () => run("save", async () => {
    setResult(null);
    await api("PATCH", `/sources/${s.id}`, { ...(endpoint !== s.endpoint && { endpoint }), ...(key && { api_key: key }), poll_minutes: poll, ...(configurable && { config }) });
    setKey("");
    const test = await api<TestResult>("POST", `/sources/${s.id}/test`);
    setResult(test);
    if (!test.ok) return;
    if (!s.enabled) await api("PATCH", `/sources/${s.id}`, { enabled: true });
    await api("POST", `/sources/${s.id}/sync`);
    setResult({ ...test, started: true });
  });
  return (
    <>
      <Tabs label="Source" value={tab} onChange={setTab} tabs={[["config", "Configuration"], ["history", "Synchronization history"]]} />
      {tab === "history" ? <History id={s.id} /> : (
        <div className="space-y-4">
          <KV items={[["Status", <StatusBadge key="s" value={s.status} />], ["Setup", s.setup_problem], ["Last error", s.last_error], ["Last success", s.last_success_at ? dateTime(s.last_success_at) : "Never"], ["Next synchronization", s.next_sync_at ? dateTime(s.next_sync_at) : "Not scheduled"], ["Homepage", s.homepage ? <ExtLink key="h" href={safeUrl(s.homepage)}>{s.homepage}</ExtLink> : null], ["License", s.license_note]]} />
          <form className="space-y-4 border-t border-line pt-4" onSubmit={(e) => { e.preventDefault(); void save(); }}>
            <fieldset disabled={!manage} className="space-y-4">
              <Field label="Endpoint" hint={s.kind === "opencti" || s.kind === "misp" ? "The address you use to open it in the browser. After changing it, enter the key again" : undefined}>{(id) => <Input id={id} value={endpoint} onChange={(e) => setEndpoint(e.target.value)} />}</Field>
              <div className="grid gap-4 sm:grid-cols-2">
                {s.auth_required !== "none" && <Field label={`API key${s.auth_required === "optional" ? " (optional)" : ""}`} hint={<>{s.api_key_hint ? `Stored key: ${s.api_key_hint}. ` : "Encrypted on the server and never shown again. "}{help?.[0]} {help?.[1] && <ExtLink href={help[1]}>Get a key</ExtLink>}</>}>{(id) => <Input id={id} type="password" autoComplete="off" value={key} placeholder={s.api_key_hint ? "Enter a new key to replace it" : ""} onChange={(e) => setKey(e.target.value)} />}</Field>}
                <Field label="Interval in minutes">{(id) => <Input id={id} type="number" min={10} max={43200} value={poll} onChange={(e) => setPoll(Number(e.target.value))} />}</Field>
              </div>
              {configurable && <ConfigFields kind={s.kind} value={config} onChange={setConfig} />}
            </fieldset>
            {result && <p role="status" className="flex items-start gap-2 text-[13px]">{result.ok ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-healthy" /> : <XCircle className="mt-0.5 size-4 shrink-0 text-critical" />}<span className="break-words">{result.ok ? `Connected${result.version ? ` to version ${String(result.version)}` : ""}${result.signed_in_as ? ` as ${String(result.signed_in_as)}` : ""} in ${String(result.latency_ms)} ms.${result.started ? " Synchronization is queued; follow it in Synchronization history." : ""}` : result.error}</span></p>}
            {manage && <div className="flex flex-wrap gap-2">
              <Button type="submit" variant="primary" busy={busy === "save"}>Save and connect</Button>
              <Button busy={busy === "test"} disabled={!!s.setup_problem} onClick={() => void run("test", async () => setResult(await api<TestResult>("POST", `/sources/${s.id}/test`)))}><PlugZap className="size-4" aria-hidden />Test connection</Button>
              <Button busy={busy === "sync"} disabled={!!s.setup_problem} onClick={() => void run("sync", () => api("POST", `/sources/${s.id}/sync`), "Synchronization queued").then(() => setTab("history"))}><RefreshCw className="size-4" aria-hidden />Synchronize now</Button>
              {s.api_key_hint && <Button onClick={() => { if (confirm(`Remove the stored API key of ${s.name}?`)) void run("key", () => api("PATCH", `/sources/${s.id}`, { api_key: "" }), "API key removed"); }}>Remove key</Button>}
              {s.is_custom && <Button variant="danger" onClick={() => { if (confirm(`Delete the source "${s.name}"? Collected records stay.`)) void run("del", () => api("DELETE", `/sources/${s.id}`), "Source deleted").then((ok) => { if (ok) onDeleted(); }); }}><Trash2 className="size-4" aria-hidden />Delete</Button>}
            </div>}
          </form>
        </div>
      )}
    </>
  );
}
