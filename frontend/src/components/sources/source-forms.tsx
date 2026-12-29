"use client";

import { t, ts, tx } from "@/lib/i18n";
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
  opencti: [t("In OpenCTI: Profile, API access, Generate token. Copy it when it is shown, because the list only has a masked version.")],
  misp: [t("In MISP: My Profile, Auth keys, Add authentication key. Copy it when it is shown.")],
  urlhaus: [t("Free Auth-Key. One key works for URLhaus, ThreatFox and MalwareBazaar."), "https://auth.abuse.ch/"], threatfox: [t("Free Auth-Key. One key works for URLhaus, ThreatFox and MalwareBazaar."), "https://auth.abuse.ch/"], bazaar: [t("Free Auth-Key. One key works for URLhaus, ThreatFox and MalwareBazaar."), "https://auth.abuse.ch/"],
  otx: [t("OTX Key in the settings of your account."), "https://otx.alienvault.com/settings"], abuseipdb: [t("API key of your account."), "https://www.abuseipdb.com/account/api"], virustotal: [t("API key of your account."), "https://www.virustotal.com/gui/my-apikey"],
  ransomware_live: [t("With a key, API Pro is used: indicators, exploited CVEs and 12 months of history. One key serves both ransomware.live sources."), "https://my.ransomware.live/"], cyberattacks: [t("With a key, API Pro is used. One key serves both ransomware.live sources."), "https://my.ransomware.live/"],
  nvd: [t("Optional and free. Makes synchronization faster."), "https://nvd.nist.gov/developers/request-an-api-key"], ghsa: [t("Optional. A token without any permission is enough."), "https://github.com/settings/tokens"],
};
const TLS_KINDS = ["misp", "opencti", "taxii"];

interface TestResult { ok: boolean; error?: string; [k: string]: unknown }

function ConfigFields({ kind, value, onChange }: { kind: string; value: Config; onChange: (v: Config) => void }) {
  const text = (k: string, label: string, hint?: string) => <Field key={k} label={label} hint={hint}>{(id) => <Input id={id} value={String(value[k] ?? "")} onChange={(e) => onChange({ ...value, [k]: e.target.value })} />}</Field>;
  if (kind === "generic") return (
    <div className="grid gap-4 sm:grid-cols-2">
      <Field label={t("Format")}>{(id) => <Select id={id} className="w-full" value={String(value.format ?? "json")} onChange={(e) => onChange({ ...value, format: e.target.value })}><option value="json">JSON</option><option value="csv">CSV</option></Select>}</Field>
      <Field label={t("Stored as")}>{(id) => <Select id={id} className="w-full" value={String(value.entity ?? "ioc")} onChange={(e) => onChange({ ...value, entity: e.target.value })}><option value="ioc">IOC</option><option value="phishing">{tx("Phishing indicator")}</option></Select>}</Field>
      {text("root", t("List location"), t("Dotted path to the list in JSON. Empty if the document is a list"))}{text("value_field", t("Indicator field"), t("Column or key that holds the indicator"))}{text("date_field", t("Date field"))}{text("malware_field", t("Malware field"))}{text("auth_header", t("Key header"), t("Header that carries the API key, for example X-Api-Key"))}
    </div>
  );
  if (TLS_KINDS.includes(kind)) return <Check checked={value.verify_tls !== false} onChange={(v) => onChange({ ...value, verify_tls: v })}>{tx("Verify the TLS certificate")}</Check>;
  return null;
}

export function CustomSourceForm({ kinds, onDone }: { kinds: Record<string, string>; onDone: () => void }) {
  const { busy, run } = useAction("sources");
  const [f, setF] = useState({ name: "", kind: "rss", endpoint: "", api_key: "", poll_minutes: 60 });
  const [config, setConfig] = useState<Config>({});
  const needs = f.kind === "misp" || f.kind === "opencti";
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); const clean = Object.fromEntries(Object.entries(f.kind === "generic" ? { format: "json", entity: "ioc", ...config } : config).filter(([, v]) => v !== "")); void run("add", () => api("POST", "/sources", { ...f, api_key: f.api_key || null, config: clean }), t("Source added")).then((ok) => { if (ok) onDone(); }); }}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("Name")}>{(id) => <Input id={id} required minLength={2} maxLength={80} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
        <Field label={t("Type")}>{(id) => <Select id={id} className="w-full" value={f.kind} onChange={(e) => { setF({ ...f, kind: e.target.value }); setConfig({}); }}>{Object.entries(kinds).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>}</Field>
      </div>
      <Field label={t("Endpoint")} hint={f.kind === "taxii" ? t("Address of the collection, ending in /collections/{id}/") : t("Private addresses must first be allowed by the server administrator")}>{(id) => <Input id={id} type="url" required value={f.endpoint} onChange={(e) => setF({ ...f, endpoint: e.target.value })} />}</Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={needs ? t("API key") : t("API key (optional)")} hint={t("Encrypted on the server and never shown again")}>{(id) => <Input id={id} type="password" autoComplete="off" required={needs} value={f.api_key} onChange={(e) => setF({ ...f, api_key: e.target.value })} />}</Field>
        <Field label={t("Interval in minutes")}>{(id) => <Input id={id} type="number" min={10} max={43200} value={f.poll_minutes} onChange={(e) => setF({ ...f, poll_minutes: Number(e.target.value) })} />}</Field>
      </div>
      <ConfigFields kind={f.kind} value={config} onChange={setConfig} />
      <Button type="submit" variant="primary" busy={busy === "add"}>{tx("Add source")}</Button>
    </form>
  );
}

function History({ id }: { id: number }) {
  const [page, setPage] = useState(1);
  const { data } = useQuery({ queryKey: ["sources", "logs", id, page], queryFn: () => get<Page<Log>>(`/sources/${id}/logs`, { page, size: 10 }), refetchInterval: 5000 });
  if (!data) return <Loading />;
  if (!data.total) return <Empty title={t("Not synchronized yet")} />;
  return (
    <>
      <DataTable rows={data.items} rowKey={(l) => l.id} columns={[
        { key: "t", head: t("Started"), className: "whitespace-nowrap", cell: (l) => dateTime(l.started_at) }, { key: "d", head: t("Duration"), right: true, cell: (l) => (l.finished_at ? `${((+new Date(l.finished_at) - +new Date(l.started_at)) / 1000).toFixed(1)} s` : "—") }, { key: "g", head: t("Trigger"), cell: (l) => human(l.trigger) },
        { key: "s", head: t("Result"), cell: (l) => <><StatusBadge value={l.status} />{l.error && <div className="mt-1 max-w-64 text-xs break-words text-soft">{ts(l.error)}</div>}</> }, { key: "c", head: t("New"), right: true, cell: (l) => num(l.created_count) }, { key: "u", head: t("Updated"), right: true, cell: (l) => num(l.updated_count) }, { key: "n", head: t("Unchanged"), right: true, cell: (l) => num(l.unchanged_count) }, { key: "r", head: t("Rejected"), right: true, cell: (l) => num(l.rejected_count) }]} />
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
    const saved = await api<Source>("PATCH", `/sources/${s.id}`, { ...(endpoint !== s.endpoint && { endpoint }), ...(key && { api_key: key }), poll_minutes: poll, ...(configurable && { config }) });
    setKey("");
    setEndpoint(saved.endpoint); // a key can select another address of the same service
    const test = await api<TestResult>("POST", `/sources/${s.id}/test`);
    setResult(test);
    if (!test.ok) return;
    if (!s.enabled) await api("PATCH", `/sources/${s.id}`, { enabled: true });
    await api("POST", `/sources/${s.id}/sync`);
    setResult({ ...test, started: true });
  });
  return (
    <>
      <Tabs label={t("Source")} value={tab} onChange={setTab} tabs={[["config", t("Configuration")], ["history", t("Synchronization history")]]} />
      {tab === "history" ? <History id={s.id} /> : (
        <div className="space-y-4">
          <KV items={[[t("Status"), <StatusBadge key="s" value={s.status} />], [t("Setup"), ts(s.setup_problem ?? "")], [t("Last error"), ts(s.last_error ?? "")], [t("Last success"), s.last_success_at ? dateTime(s.last_success_at) : t("Never")], [t("Next synchronization"), s.next_sync_at ? dateTime(s.next_sync_at) : t("Not scheduled")], [t("Homepage"), s.homepage ? <ExtLink key="h" href={safeUrl(s.homepage)}>{s.homepage}</ExtLink> : null], [t("License"), s.license_note]]} />
          <form className="space-y-4 border-t border-line pt-4" onSubmit={(e) => { e.preventDefault(); void save(); }}>
            <fieldset disabled={!manage} className="space-y-4">
              <Field label={t("Endpoint")} hint={s.kind === "opencti" || s.kind === "misp" ? t("The address you use to open it in the browser. After changing it, enter the key again") : undefined}>{(id) => <Input id={id} value={endpoint} onChange={(e) => setEndpoint(e.target.value)} />}</Field>
              <div className="grid gap-4 sm:grid-cols-2">
                {s.auth_required !== "none" && <Field label={t("API key{0}", s.auth_required === "optional" ? " (optional)" : "")} hint={<>{s.api_key_hint ? `${t("Stored key: {0}.", s.api_key_hint)} ` : `${t("Encrypted on the server and never shown again.")} `}{help?.[0]} {help?.[1] && <ExtLink href={help[1]}>{tx("Get a key")}</ExtLink>}</>}>{(id) => <Input id={id} type="password" autoComplete="off" value={key} placeholder={s.api_key_hint ? t("Enter a new key to replace it") : ""} onChange={(e) => setKey(e.target.value)} />}</Field>}
                <Field label={t("Interval in minutes")}>{(id) => <Input id={id} type="number" min={10} max={43200} value={poll} onChange={(e) => setPoll(Number(e.target.value))} />}</Field>
              </div>
              {configurable && <ConfigFields kind={s.kind} value={config} onChange={setConfig} />}
            </fieldset>
            {result && <p role="status" className="flex items-start gap-2 text-[13px]">{result.ok ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-healthy" /> : <XCircle className="mt-0.5 size-4 shrink-0 text-critical" />}<span className="break-words">{result.ok ? t("Connected{0}{1} in {2} ms.{3}", result.version ? ` ${t("to version {0}", String(result.version))}` : "", result.signed_in_as ? ` ${t("as {0}", String(result.signed_in_as))}` : "", String(result.latency_ms), result.started ? ` ${t("Synchronization is queued; follow it in Synchronization history.")}` : "") : result.error}</span></p>}
            {manage && <div className="flex flex-wrap gap-2">
              <Button type="submit" variant="primary" busy={busy === "save"}>{tx("Save and connect")}</Button>
              <Button busy={busy === "test"} disabled={!!s.setup_problem} onClick={() => void run("test", async () => setResult(await api<TestResult>("POST", `/sources/${s.id}/test`)))}><PlugZap className="size-4" aria-hidden />{tx("Test connection")}</Button>
              <Button busy={busy === "sync"} disabled={!!s.setup_problem} onClick={() => void run("sync", () => api("POST", `/sources/${s.id}/sync`), t("Synchronization queued")).then(() => setTab("history"))}><RefreshCw className="size-4" aria-hidden />{tx("Synchronize now")}</Button>
              {s.api_key_hint && <Button onClick={() => { if (confirm(t("Remove the stored API key of {0}?", s.name))) void run("key", async () => setEndpoint((await api<Source>("PATCH", `/sources/${s.id}`, { api_key: "" })).endpoint), t("API key removed")); }}>{tx("Remove key")}</Button>}
              {s.is_custom && <Button variant="danger" onClick={() => { if (confirm(t("Delete the source \"{0}\"? Collected records stay.", s.name))) void run("del", () => api("DELETE", `/sources/${s.id}`), t("Source deleted")).then((ok) => { if (ok) onDeleted(); }); }}><Trash2 className="size-4" aria-hidden />{tx("Delete")}</Button>}
            </div>}
          </form>
        </div>
      )}
    </>
  );
}
