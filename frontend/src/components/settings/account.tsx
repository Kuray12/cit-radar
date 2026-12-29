"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, get } from "@/lib/api";
import { ago, dateTime } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Me } from "@/lib/types";
import { Badge, Button, DataTable, Field, Input, KV, Loading, Panel } from "../ui";

export function PasswordForm({ forced }: { forced: boolean }) {
  const { busy, run } = useAction("me", "sessions");
  const [f, setF] = useState({ current: "", next: "", again: "" });
  const differs = !!f.again && f.next !== f.again;
  return (
    <Panel title={t("Password")}>
      {forced && <p className="mb-3 text-[13px] text-medium">{tx("Choose your own password before you continue.")}</p>}
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); if (differs) return; void run("pw", () => api("POST", "/auth/password", { current_password: f.current, new_password: f.next }), t("Password changed. Your other sessions were signed out.")).then((ok) => { if (ok) setF({ current: "", next: "", again: "" }); }); }}>
        <Field label={t("Current password")}>{(id) => <Input id={id} type="password" required autoComplete="current-password" value={f.current} onChange={(e) => setF({ ...f, current: e.target.value })} />}</Field>
        <Field label={t("New password")}>{(id) => <Input id={id} type="password" required autoComplete="new-password" value={f.next} onChange={(e) => setF({ ...f, next: e.target.value })} />}</Field>
        <Field label={t("Repeat the new password")} hint={differs ? <span className="text-critical">{tx("The passwords differ")}</span> : undefined}>{(id) => <Input id={id} type="password" required autoComplete="new-password" value={f.again} onChange={(e) => setF({ ...f, again: e.target.value })} />}</Field>
        <Button type="submit" variant="primary" busy={busy === "pw"} disabled={differs}>{tx("Change password")}</Button>
      </form>
    </Panel>
  );
}

export function Mfa({ me }: { me: Me }) {
  const { busy, run } = useAction("me");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [setup, setSetup] = useState<{ secret: string; qr_svg: string } | null>(null);
  const on = me.user.mfa_enabled;
  const field = <Field label={t("Confirm with your password")}>{(id) => <Input id={id} type="password" required autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>;
  return (
    <Panel title={t("Multi-factor authentication")} action={<Badge color={on ? "var(--color-healthy)" : "var(--color-medium)"}>{on ? t("On") : t("Off")}</Badge>}>
      {me.mfa_setup_required && <p className="mb-3 text-[13px] text-medium">{tx("Your role requires MFA. Set it up to continue.")}</p>}
      {on ? (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void run("off", () => api("POST", "/auth/mfa/disable", { password }), t("MFA is off")).then(() => setPassword("")); }}><p className="text-[13px] text-soft">{tx("Sign-in asks for a code from your authenticator app.")}</p>{field}<Button type="submit" variant="danger" busy={busy === "off"}>{tx("Turn off MFA")}</Button></form>
      ) : !setup ? (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void run("setup", async () => { setSetup(await api("POST", "/auth/mfa/setup", { password })); setPassword(""); }); }}><p className="text-[13px] text-soft">{tx("Use an authenticator app that supports TOTP codes.")}</p>{field}<Button type="submit" variant="primary" busy={busy === "setup"}>{tx("Set up MFA")}</Button></form>
      ) : (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void run("on", () => api("POST", "/auth/mfa/enable", { code }), t("MFA is on")).then((ok) => { setCode(""); if (ok) setSetup(null); }); }}>
          <p className="text-[13px] text-soft">{tx("Scan the code, then enter the six digits from the app.")}</p>
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src={`data:image/svg+xml;utf8,${encodeURIComponent(setup.qr_svg)}`} alt={t("QR code for the authenticator app")} className="size-44 rounded bg-white p-1" />
          <p className="text-xs text-dim">{tx("Manual entry:")} <code className="font-mono break-all text-ink">{setup.secret}</code></p>
          <Field label={t("Code")}>{(id) => <Input id={id} inputMode="numeric" pattern="\d{6}" maxLength={6} required autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />}</Field>
          <Button type="submit" variant="primary" busy={busy === "on"}>{tx("Turn on MFA")}</Button>
        </form>
      )}
    </Panel>
  );
}

export function Profile({ me }: { me: Me }) {
  const { busy, run } = useAction("me");
  const [name, setName] = useState(me.user.full_name);
  return (
    <Panel title={t("Profile")}>
      <KV items={[[t("Username"), me.user.username], [t("Email"), me.user.email], [t("Role"), ts(me.user.role_label)], [t("Last sign-in"), dateTime(me.user.last_login_at)]]} />
      <form className="mt-4 space-y-3" onSubmit={(e) => { e.preventDefault(); void run("save", () => api("PATCH", "/auth/me", { full_name: name }), t("Profile saved")); }}><Field label={t("Display name")}>{(id) => <Input id={id} maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />}</Field><Button type="submit" busy={busy === "save"}>{tx("Save")}</Button></form>
    </Panel>
  );
}

interface Session { id: number; ip: string | null; user_agent: string; created_at: string; last_seen_at: string; expires_at: string; persistent: boolean; current: boolean }
export function Sessions() {
  const { run } = useAction("sessions");
  const { data } = useQuery({ queryKey: ["sessions"], queryFn: () => get<Session[]>("/auth/sessions") });
  return <Panel title={t("Active sessions")} className="lg:col-span-2">{!data ? <Loading rows={2} /> : <DataTable rows={data} rowKey={(s) => s.id} columns={[{ key: "b", head: t("Browser"), className: "max-w-96", cell: (s) => <span className="line-clamp-1" title={s.user_agent}>{s.user_agent}</span> }, { key: "i", head: t("IP address"), cell: (s) => s.ip ?? "—" }, { key: "l", head: t("Last activity"), cell: (s) => ago(s.last_seen_at) }, { key: "e", head: t("Expires"), cell: (s) => <>{dateTime(s.expires_at)}{s.persistent && <div className="text-xs text-dim">{tx("Remember Me")}</div>}</> }, { key: "x", head: "", cell: (s) => (s.current ? <Badge color="var(--color-healthy)">{tx("This session")}</Badge> : <Button onClick={() => void run("x", () => api("DELETE", `/auth/sessions/${s.id}`), t("Session signed out"))}>{tx("Sign out")}</Button>) }]} />}</Panel>;
}
