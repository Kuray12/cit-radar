"use client";

import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus } from "lucide-react";
import { useState } from "react";
import { api, get } from "@/lib/api";
import { ago, dateTime } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { User } from "@/lib/types";
import { useMe } from "../shell/me";
import { Badge, Button, Check, DataTable, Dialog, ErrorNote, Field, Input, Loading, Panel, Select, StatusBadge } from "../ui";

export interface RoleData { roles: { id: number; name: string; label: string; description: string; permissions: string[]; users: number }[]; permissions: { code: string; description: string }[] }
export const useRoles = () => useQuery({ queryKey: ["roles"], queryFn: () => get<RoleData>("/roles") });

function UserForm({ user, onDone }: { user: User | null; onDone: () => void }) {
  const me = useMe();
  const { data: roles } = useRoles();
  const { busy, run } = useAction("users", "roles", "me");
  // Only roles that hold no more permissions than one's own can be assigned.
  const allowed = roles?.roles.filter((r) => r.permissions.every((p) => me.permissions.includes(p))) ?? [];
  const [f, setF] = useState({ username: user?.username ?? "", email: user?.email ?? "", full_name: user?.full_name ?? "", role_id: user?.role_id ?? 0, password: "", is_active: user?.is_active ?? true });
  const role = f.role_id || allowed.find((r) => r.name === "viewer")?.id || 0;
  const self = user?.id === me.user.id;
  const locked = !!user?.locked_until && new Date(user.locked_until) > new Date();
  const patch = (body: object, text: string) => run("patch", () => api("PATCH", `/users/${user?.id}`, body), text).then((ok) => { if (ok) onDone(); });
  return (
    <form className="space-y-4" onSubmit={(e) => {
      e.preventDefault();
      if (user) void patch({ email: f.email, full_name: f.full_name, role_id: role, is_active: f.is_active, password: f.password || null }, "User saved");
      else void run("new", () => api("POST", "/users", { username: f.username, email: f.email, full_name: f.full_name, role_id: role, password: f.password }), "User created").then((ok) => { if (ok) onDone(); });
    }}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Username">{(id) => <Input id={id} required disabled={!!user} pattern="[a-zA-Z0-9._\-]{3,64}" title="3 to 64 letters, digits, dots, dashes or underscores" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} />}</Field>
        <Field label="Full name">{(id) => <Input id={id} maxLength={120} value={f.full_name} onChange={(e) => setF({ ...f, full_name: e.target.value })} />}</Field>
        <Field label="Email">{(id) => <Input id={id} type="email" required value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />}</Field>
        <Field label="Role">{(id) => <Select id={id} className="w-full" disabled={self} value={role} onChange={(e) => setF({ ...f, role_id: Number(e.target.value) })}>{allowed.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}</Select>}</Field>
      </div>
      <Field label={user ? "New password" : "Initial password"} hint={user ? "Leave empty to keep the current password" : "The user must change it at the first sign-in"}>{(id) => <Input id={id} type="password" autoComplete="new-password" required={!user} value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />}</Field>
      {user && !self && <Check checked={f.is_active} onChange={(is_active) => setF({ ...f, is_active })}>Account is active</Check>}
      <div className="flex flex-wrap gap-2"><Button type="submit" variant="primary" busy={!!busy}>{user ? "Save" : "Create user"}</Button>{locked && <Button onClick={() => void patch({ unlock: true }, "Account unlocked")}>Unlock account</Button>}{user?.mfa_enabled && !self && <Button variant="danger" onClick={() => { if (confirm(`Remove the MFA device of ${user.username}? The user is signed out.`)) void patch({ reset_mfa: true }, "MFA removed"); }}>Reset MFA</Button>}</div>
    </form>
  );
}

export function UserList() {
  const { can } = useMe();
  const [form, setForm] = useState<{ user: User | null } | null>(null);
  const [q, setQ] = useState("");
  const { data, error } = useQuery({ queryKey: ["users", q], queryFn: () => get<User[]>("/users", { q }), placeholderData: (p) => p });
  const manage = can("users.manage");
  return (
    <Panel title="Users" action={<div className="flex gap-2"><Input type="search" aria-label="Search users" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} />{manage && <Button variant="primary" onClick={() => setForm({ user: null })}><Plus className="size-4" aria-hidden />New user</Button>}</div>}>
      {error ? <ErrorNote error={error} /> : !data ? <Loading /> : <DataTable rows={data} rowKey={(u) => u.id} columns={[{ key: "u", head: "User", cell: (u) => <><span className="font-medium">{u.full_name || u.username}</span><div className="text-xs text-dim">{u.username}</div></> }, { key: "e", head: "Email", cell: (u) => u.email }, { key: "r", head: "Role", cell: (u) => <Badge color="var(--color-cyan)">{u.role_label}</Badge> }, { key: "s", head: "Status", cell: (u) => (u.locked_until && new Date(u.locked_until) > new Date() ? <StatusBadge value="locked" /> : <StatusBadge value={u.is_active ? "active" : "disabled"} />) }, { key: "m", head: "MFA", cell: (u) => (u.mfa_enabled ? "On" : "Off") }, { key: "l", head: "Last sign-in", cell: (u) => <span title={dateTime(u.last_login_at)}>{ago(u.last_login_at)}</span> }, { key: "x", head: "", cell: (u) => manage && <Button size="icon" variant="ghost" aria-label={`Edit ${u.username}`} onClick={() => setForm({ user: u })}><Pencil className="size-4" /></Button> }]} />}
      <Dialog open={!!form} onClose={() => setForm(null)} title={form?.user ? `Edit ${form.user.username}` : "New user"}>{form && <UserForm user={form.user} onDone={() => setForm(null)} />}</Dialog>
    </Panel>
  );
}

function RoleMatrix({ data }: { data: RoleData }) {
  const { can } = useMe();
  const { busy, run } = useAction("roles", "me");
  const [draft, setDraft] = useState(() => Object.fromEntries(data.roles.map((r) => [r.id, r.permissions])));
  const changed = data.roles.filter((r) => [...(draft[r.id] ?? [])].sort().join() !== [...r.permissions].sort().join());
  return (
    <>
      <div className="overflow-x-auto"><table className="w-full text-[13px]"><thead><tr className="border-b border-line text-left text-xs text-dim"><th className="px-2 py-2 font-medium">Permission</th>{data.roles.map((r) => <th key={r.id} className="px-2 py-2 text-center font-medium" title={r.description}>{r.label}<br />{r.users} {r.users === 1 ? "user" : "users"}</th>)}</tr></thead>
        <tbody>{data.permissions.map((p) => <tr key={p.code} className="border-b border-line/50"><td className="px-2 py-1.5">{p.description}<div className="text-[11px] text-dim">{p.code}</div></td>{data.roles.map((r) => { const list = draft[r.id] ?? []; const on = list.includes(p.code); return <td key={r.id} className="text-center"><input type="checkbox" className="size-4 accent-[#12e2f5]" aria-label={`${r.label}: ${p.description}`} checked={on} disabled={r.name === "super_admin" || !can("roles.manage")} onChange={() => setDraft({ ...draft, [r.id]: on ? list.filter((x) => x !== p.code) : [...list, p.code] })} /></td>; })}</tr>)}</tbody></table></div>
      {can("roles.manage") && <Button className="mt-3" variant="primary" disabled={!changed.length} busy={busy === "save"} onClick={() => void run("save", async () => { for (const r of changed) await api("PUT", `/roles/${r.id}/permissions`, { permissions: draft[r.id] }); }, "Permissions saved")}>Save permissions</Button>}
    </>
  );
}
export function Roles() {
  const { data, error } = useRoles();
  return <Panel title="Roles and permissions"><p className="mb-3 text-[13px] text-soft">Anything not ticked is refused by the server. Super Admin always holds every permission.</p>{error ? <ErrorNote error={error} /> : !data ? <Loading rows={10} /> : <RoleMatrix key={JSON.stringify(data.roles.map((r) => r.permissions))} data={data} />}</Panel>;
}
