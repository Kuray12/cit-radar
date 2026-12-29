"use client";

import { useQuery } from "@tanstack/react-query";
import { History, Mail, Pencil, Plus, Send, Server, Trash2 } from "lucide-react";
import { useState } from "react";
import { Gate } from "@/components/shell/me";
import { Badge, Button, Check, DataTable, Dialog, Empty, ErrorNote, Field, Input, Loading, PageHeader, Panel, Select, StatusBadge, Switch, Textarea } from "@/components/ui";
import { api, get } from "@/lib/api";
import { ago, dateTime, human } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import { t, ts, tx } from "@/lib/i18n";
import type { Customer } from "@/lib/types";

interface Channel {
  id: number; name: string; kind: "email" | "telegram"; recipients: string[]; chat_id: string; has_token: boolean; customer_id: number | null; customer: string | null;
  categories: string[]; min_severity: string; language: string; enabled: boolean; status: string; last_error: string; last_sent_at: string | null;
}
interface Smtp { host: string; port: number; security: string; username: string; from_address: string; from_name: string; has_password: boolean; configured: boolean }
const PRESETS: Record<string, Partial<Smtp>> = {
  Gmail: { host: "smtp.gmail.com", port: 587, security: "starttls" }, "Microsoft 365": { host: "smtp.office365.com", port: 587, security: "starttls" },
};

function SmtpForm({ initial, onClose }: { initial: Smtp; onClose: () => void }) {
  const { busy, run } = useAction("smtp");
  const [f, setF] = useState(initial);
  const [password, setPassword] = useState("");
  const set = (v: Partial<Smtp>) => setF({ ...f, ...v });
  const { host, port, security, username, from_address, from_name } = f;
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void run("save", () => api("PUT", "/smtp", { host: host.trim(), port, security, username: username.trim(), from_address, from_name, password: password || null }), t("Mail server saved")).then((ok) => { if (ok) onClose(); }); }}>
      <p className="text-[13px] text-soft">{tx("E-mail needs a server that sends it. This is set up once for all channels.")}</p>
      <div className="flex flex-wrap items-center gap-2 text-[13px]"><span className="text-soft">{tx("Fill in for")}</span>{Object.entries(PRESETS).map(([k, v]) => <Button key={k} onClick={() => set(v)}>{k}</Button>)}</div>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("Server")}>{(id) => <Input id={id} required placeholder="mail.example.com" value={host} onChange={(e) => set({ host: e.target.value })} />}</Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label={t("Port")}>{(id) => <Select id={id} className="w-full" value={port} onChange={(e) => set({ port: Number(e.target.value) })}>{[587, 465, 25, 2525].map((p) => <option key={p}>{p}</option>)}</Select>}</Field>
          <Field label={t("Security")}>{(id) => <Select id={id} className="w-full" value={security} onChange={(e) => set({ security: e.target.value })}><option value="starttls">STARTTLS</option><option value="ssl">SSL/TLS</option><option value="none">{tx("None")}</option></Select>}</Field>
        </div>
        <Field label={t("Username")}>{(id) => <Input id={id} autoComplete="off" value={username} onChange={(e) => set({ username: e.target.value })} />}</Field>
        <Field label={t("Password")} hint={f.has_password ? t("Leave empty to keep the stored password") : t("Gmail and Microsoft 365 need an app password")}>{(id) => <Input id={id} type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>
        <Field label={t("Sender address")} hint={t("Most servers only accept an address of a domain that belongs to you, such as no-reply@citradar.example.com")}>{(id) => <Input id={id} required value={from_address} onChange={(e) => set({ from_address: e.target.value })} />}</Field>
        <Field label={t("Sender name")}>{(id) => <Input id={id} required maxLength={80} value={from_name} onChange={(e) => set({ from_name: e.target.value })} />}</Field>
      </div>
      <div className="flex justify-end gap-2"><Button onClick={onClose}>{tx("Cancel")}</Button><Button type="submit" variant="primary" busy={busy === "save"}>{tx("Save")}</Button></div>
    </form>
  );
}

function ChannelForm({ kind, channel: c, categories, onClose }: { kind: Channel["kind"]; channel: Channel | null; categories: Record<string, string>; onClose: () => void }) {
  const { busy, run } = useAction("channels");
  const { data: customers } = useQuery({ queryKey: ["customers"], queryFn: () => get<Customer[]>("/customers") });
  const [f, setF] = useState({ name: c?.name ?? "", recipients: c?.recipients.join("\n") ?? "", token: "", chat_id: c?.chat_id ?? "", customer_id: c?.customer_id ?? 0, categories: c?.categories ?? ["asset", "kev", "critical_cve"], min_severity: c?.min_severity ?? "high", language: c?.language ?? "id" });
  const [chats, setChats] = useState<{ id: string; name: string }[] | null>(null);
  const set = (v: Partial<typeof f>) => setF((x) => ({ ...x, ...v }));
  const save = () => run("save", () => api(c ? "PUT" : "POST", `/channels${c ? `/${c.id}` : ""}`, {
    ...f, kind, customer_id: f.customer_id || null, token: f.token.trim() || null, chat_id: kind === "telegram" ? f.chat_id.trim() : "", recipients: kind === "email" ? f.recipients.split(/[\s,;]+/).filter(Boolean) : [], enabled: c?.enabled ?? true,
  }), t("Channel saved")).then((ok) => { if (ok) onClose(); });
  const find = () => run("find", async () => { const found = await api<{ id: string; name: string }[]>("POST", "/telegram/chats", { token: f.token }); setChats(found); if (found.length === 1) set({ chat_id: found[0]!.id }); });
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <Field label={t("Name")}>{(id) => <Input id={id} required minLength={2} maxLength={80} placeholder={t("For example SOC team")} value={f.name} onChange={(e) => set({ name: e.target.value })} />}</Field>
      {kind === "email" ? <Field label={t("Recipients")} hint={t("One address per line, at most 20")}>{(id) => <Textarea id={id} required rows={3} placeholder="soc@example.com" value={f.recipients} onChange={(e) => set({ recipients: e.target.value })} />}</Field> : <>
        <ol className="list-decimal space-y-1 pl-5 text-[13px] text-soft"><li>{tx("In Telegram, write /newbot to @BotFather and copy the token it gives you.")}</li><li>{tx("Send any message to your new bot, or add it to a group and write /start there.")}</li><li>{tx("Paste the token here and press Find chats.")}</li></ol>
        <div className="flex items-end gap-2"><Field className="min-w-0 flex-1" label={t("Bot token")} hint={c?.has_token ? t("Leave empty to keep the stored token") : undefined}>{(id) => <Input id={id} type="password" autoComplete="new-password" required={!c?.has_token} value={f.token} onChange={(e) => set({ token: e.target.value })} />}</Field><Button className={c?.has_token ? "mb-6" : ""} disabled={!f.token.trim()} busy={busy === "find"} onClick={() => void find()}>{tx("Find chats")}</Button></div>
        {chats && !chats.length && <p className="text-[13px] text-medium">{tx("No chat found. Send a message to the bot first, then try again.")}</p>}
        {!!chats?.length && <Field label={t("Chat")}>{(id) => <Select id={id} className="w-full" value={f.chat_id} onChange={(e) => set({ chat_id: e.target.value })}><option value="">{tx("Choose a chat")}</option>{chats.map((x) => <option key={x.id} value={x.id}>{x.name} ({x.id})</option>)}</Select>}</Field>}
        <Field label={t("Chat ID")}>{(id) => <Input id={id} required value={f.chat_id} onChange={(e) => set({ chat_id: e.target.value })} />}</Field>
      </>}
      <div className="grid gap-4 sm:grid-cols-3">
        <Field label={t("Content")}>{(id) => <Select id={id} className="w-full" value={f.customer_id} onChange={(e) => set({ customer_id: Number(e.target.value) })}><option value={0}>{tx("Internal: all customers")}</option>{customers?.map((x) => <option key={x.id} value={x.id}>{t("Only {0}", x.name)}</option>)}</Select>}</Field>
        <Field label={t("Minimum severity")}>{(id) => <Select id={id} className="w-full" value={f.min_severity} onChange={(e) => set({ min_severity: e.target.value })}>{["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{human(s)}</option>)}</Select>}</Field>
        <Field label={t("Language")}>{(id) => <Select id={id} className="w-full" value={f.language} onChange={(e) => set({ language: e.target.value })}><option value="id">Bahasa Indonesia</option><option value="en">English</option></Select>}</Field>
      </div>
      {f.customer_id ? <p className="text-[13px] text-soft">{tx("This channel only receives alerts and reports about this customer, without links into the platform.")}</p>
        : <fieldset><legend className="mb-1.5 text-[13px] text-soft">{tx("Send notifications about")}</legend><div className="grid gap-1.5 sm:grid-cols-2">{Object.entries(categories).map(([k, l]) => <Check key={k} checked={f.categories.includes(k)} onChange={(on) => set({ categories: on ? [...f.categories, k] : f.categories.filter((x) => x !== k) })}>{ts(l)}</Check>)}</div></fieldset>}
      <div className="flex justify-end gap-2"><Button onClick={onClose}>{tx("Cancel")}</Button><Button type="submit" variant="primary" busy={busy === "save"} disabled={!f.customer_id && !f.categories.length}>{tx("Save channel")}</Button></div>
    </form>
  );
}

function Log({ channel }: { channel: Channel }) {
  const { data, error } = useQuery({ queryKey: ["channels", channel.id, "log"], queryFn: () => get<{ id: number; subject: string; items: number; error: string; created_at: string }[]>(`/channels/${channel.id}/log`) });
  return error ? <ErrorNote error={error} /> : !data ? <Loading /> : !data.length ? <Empty title={t("Nothing sent yet")} /> : <DataTable rows={data} rowKey={(r) => r.id} columns={[
    { key: "t", head: t("Time"), className: "whitespace-nowrap", cell: (r) => dateTime(r.created_at) }, { key: "s", head: t("Message"), cell: (r) => <>{r.subject}{r.error && <div className="text-xs text-critical">{ts(r.error)}</div>}</> }, { key: "r", head: t("Result"), cell: (r) => <StatusBadge value={r.error ? "error" : "success"} /> }]} />;
}

function View() {
  const { busy, run } = useAction("channels");
  const { data, error } = useQuery({ queryKey: ["channels"], queryFn: () => get<{ categories: Record<string, string>; items: Channel[] }>("/channels"), refetchInterval: 30_000 });
  const { data: smtp } = useQuery({ queryKey: ["smtp"], queryFn: () => get<Smtp>("/smtp") });
  const [form, setForm] = useState<{ kind: Channel["kind"]; channel: Channel | null } | null>(null);
  const [mail, setMail] = useState(false);
  const [log, setLog] = useState<Channel | null>(null);
  const toggle = (c: Channel, enabled: boolean) => run("toggle", () => api("PUT", `/channels/${c.id}`, { ...c, token: null, enabled }));
  const add = <><Button variant="primary" onClick={() => setForm({ kind: "telegram", channel: null })}><Plus className="size-4" aria-hidden />Telegram</Button><Button variant="primary" onClick={() => setForm({ kind: "email", channel: null })}><Plus className="size-4" aria-hidden />{tx("E-mail")}</Button></>;
  return (
    <div className="space-y-3">
      <Panel title={t("Channels")} action={<span className="flex gap-2">{add}</span>}>
        {error ? <ErrorNote error={error} /> : !data ? <Loading /> : !data.items.length ? <Empty title={t("No channel yet")}>{tx("Connect Telegram or enter e-mail recipients to receive alerts outside the platform.")}</Empty> : (
          <DataTable rows={data.items} rowKey={(c) => c.id} columns={[
            { key: "n", head: t("Channel"), cell: (c) => <span className="flex items-start gap-2.5">{c.kind === "email" ? <Mail className="mt-0.5 size-4 shrink-0 text-cyan" aria-hidden /> : <Send className="mt-0.5 size-4 shrink-0 text-cyan" aria-hidden />}<span className="min-w-40"><span className="font-medium">{c.name}</span><span className="block text-xs break-all text-dim">{c.kind === "email" ? c.recipients.join(", ") : `Telegram ${c.chat_id}`}</span></span></span> },
            { key: "c", head: t("Content"), cell: (c) => <>{c.customer ? t("Only {0}", c.customer) : c.categories.map((k) => ts(data.categories[k] ?? k)).join(", ")}<div className="text-xs text-dim">{tx("{0} and above", human(c.min_severity))}</div></> },
            { key: "s", head: t("Status"), cell: (c) => <><StatusBadge value={c.status} />{c.last_error ? <div className="mt-1 max-w-80 text-xs text-critical">{ts(c.last_error)}</div> : c.last_sent_at && <div className="mt-1 text-xs text-dim">{tx("Last sent {0}", ago(c.last_sent_at))}</div>}</> },
            { key: "e", head: t("Active"), cell: (c) => <Switch checked={c.enabled} label={t("{0} active", c.name)} onChange={(v) => void toggle(c, v)} /> },
            { key: "a", head: "", cell: (c) => <span className="flex items-center"><Button busy={busy === `test${c.id}`} onClick={() => void run(`test${c.id}`, () => api("POST", `/channels/${c.id}/test`), t("Test message sent"))}>{tx("Send test")}</Button>
              <Button size="icon" variant="ghost" title={t("History")} aria-label={t("History of {0}", c.name)} onClick={() => setLog(c)}><History className="size-4" /></Button><Button size="icon" variant="ghost" aria-label={t("Edit {0}", c.name)} onClick={() => setForm({ kind: c.kind, channel: c })}><Pencil className="size-4" /></Button>
              <Button size="icon" variant="ghost" aria-label={t("Delete {0}", c.name)} onClick={() => { if (confirm(t("Delete the channel \"{0}\"?", c.name))) void run("del", () => api("DELETE", `/channels/${c.id}`), t("Channel deleted")); }}><Trash2 className="size-4" /></Button></span> }]} />
        )}
      </Panel>
      <Panel title={t("Mail server")} icon={<Server className="size-5 text-cyan" aria-hidden />} action={smtp && <Button onClick={() => setMail(true)}>{smtp.configured ? tx("Change") : tx("Set up")}</Button>}>
        {!smtp ? <Loading rows={2} /> : smtp.configured ? <p className="text-[13px] text-soft">{smtp.host}:{smtp.port}, {tx("sender {0}", `${smtp.from_name} <${smtp.from_address}>`)}</p> : <p className="flex flex-wrap items-center gap-2 text-[13px] text-soft"><Badge color="var(--color-medium)">{tx("Not set up")}</Badge>{tx("E-mail channels need this once. Telegram works without it.")}</p>}
      </Panel>
      <Dialog open={!!form} onClose={() => setForm(null)} title={form?.channel ? t("Edit channel") : form?.kind === "email" ? t("Add e-mail recipients") : t("Connect Telegram")} wide>{form && data && <ChannelForm kind={form.kind} channel={form.channel} categories={data.categories} onClose={() => setForm(null)} />}</Dialog>
      <Dialog open={mail} onClose={() => setMail(false)} title={t("Mail server")} wide>{smtp && <SmtpForm initial={smtp} onClose={() => setMail(false)} />}</Dialog>
      <Dialog open={!!log} onClose={() => setLog(null)} title={t("Sent messages")} wide>{log && <Log channel={log} />}</Dialog>
    </div>
  );
}
export default function Page() { return <Gate perm="integration.manage"><PageHeader title={t("Notification Channels")} description={t("Send alerts and finished reports to Telegram or e-mail.")} /><View /></Gate>; }
