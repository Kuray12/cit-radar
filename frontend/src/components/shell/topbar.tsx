"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, ChevronDown, CircleUserRound, LogOut, Menu, Search } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { DropdownMenu as M } from "radix-ui";
import { useEffect, useRef, useState } from "react";
import { api, get } from "@/lib/api";
import { ago, cn, dateTime, SEV } from "@/lib/format";
import type { Freshness, Note, Page, Severity } from "@/lib/types";
import { DashboardControls } from "../dashboard/view";
import { useToast } from "../providers";
import { LanguageMenu } from "../language";
import { useMe } from "./me";
import { TYPE_ICON } from "./nav";

interface Hit { title: string; path: string; severity: Severity; subtitle: string }
interface Group { type: string; label: string; items: Hit[] }

function GlobalSearch() {
  const router = useRouter();
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const [q, setQ] = useState("");
  const [term, setTerm] = useState("");
  const [open, setOpen] = useState(false);
  const [index, setIndex] = useState(0);
  useEffect(() => { const t = setTimeout(() => { setTerm(q.trim()); setIndex(0); }, 220); return () => clearTimeout(t); }, [q]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); input.current?.focus(); input.current?.select(); } };
    const away = (e: PointerEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    addEventListener("keydown", key);
    addEventListener("pointerdown", away);
    return () => { removeEventListener("keydown", key); removeEventListener("pointerdown", away); };
  }, []);
  const { data, isFetching, error } = useQuery({ queryKey: ["search", term], enabled: term.length >= 2, queryFn: () => get<{ groups: Group[] }>("/search", { q: term }) });
  const hits = data?.groups.flatMap((g) => g.items) ?? [];
  const go = (h: Hit) => { setOpen(false); input.current?.blur(); router.push(h.path); };
  let n = -1;
  return (
    <div ref={box} className="relative w-full max-w-[578px]">
      <Search className="pointer-events-none absolute top-1/2 left-3 size-5 -translate-y-1/2 text-cyan" aria-hidden />
      <input ref={input} type="search" role="combobox" aria-expanded={open && term.length >= 2} aria-controls="search-results" aria-label={t("Search threat, CVE, actor, or IOC")} placeholder={t("Search threat, CVE, actor, or IOC...")}
        value={q} onChange={(e) => { setQ(e.target.value); setOpen(true); }} onFocus={() => setOpen(true)}
        onKeyDown={(e) => {
          if (e.key === "Escape") { setOpen(false); input.current?.blur(); }
          if (e.key === "ArrowDown") { e.preventDefault(); setIndex((i) => Math.min(i + 1, hits.length - 1)); }
          if (e.key === "ArrowUp") { e.preventDefault(); setIndex((i) => Math.max(i - 1, 0)); }
          const hit = hits[index];
          if (e.key === "Enter" && hit) go(hit);
        }}
        className="field h-[38px] w-full rounded-lg pr-20 pl-[52px] text-[14px] [&::-webkit-search-cancel-button]:hidden" />
      <kbd className="absolute top-1/2 right-2 hidden -translate-y-1/2 rounded border border-line-2 bg-panel-2 px-2 py-0.5 font-sans text-xs text-soft sm:block">Ctrl + K</kbd>
      {open && term.length >= 2 && (
        <div id="search-results" role="listbox" className="absolute top-full right-0 left-0 z-50 mt-1.5 max-h-[70dvh] overflow-y-auto rounded-lg border border-line-2 bg-panel p-1.5 shadow-2xl">
          {error && <p className="p-3 text-[13px] text-critical">{ts(error.message)}</p>}
          {isFetching && !data && <p className="p-3 text-[13px] text-soft">{tx("Searching…")}</p>}
          {data && !hits.length && <p className="p-3 text-[13px] text-soft">{tx("Nothing in the collected intelligence matches “{0}”.", term)}</p>}
          {data?.groups.map((g) => {
            const Icon = TYPE_ICON[g.type] ?? Search;
            return (
              <div key={g.type}>
                <p className="px-2.5 pt-2 pb-1 text-xs text-dim">{ts(g.label)}</p>
                {g.items.map((h) => {
                  n += 1;
                  const mine = n;
                  return (
                    <button key={`${g.type}${h.path}`} type="button" role="option" aria-selected={mine === index} onMouseEnter={() => setIndex(mine)} onClick={() => go(h)}
                      className={cn("flex w-full items-center gap-3 rounded-md px-2.5 py-1.5 text-left", mine === index && "bg-panel-2")}>
                      <Icon className="size-4 shrink-0" style={{ color: SEV[h.severity] }} aria-hidden />
                      <span className="min-w-0 flex-1"><span className="block truncate text-[13px]">{h.title}</span>{h.subtitle && <span className="block truncate text-xs text-dim">{h.subtitle}</span>}</span>
                    </button>
                  );
                })}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function Notifications() {
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ["notes", "bell"], queryFn: () => get<Page<Note> & { unread: number }>("/notifications", { size: 8 }), refetchInterval: 45_000 });
  const unread = data?.unread ?? 0;
  const read = async (ids: number[] | null) => { await api("POST", "/notifications/read", { ids }); await qc.invalidateQueries({ queryKey: ["notes"] }); };
  return (
    <M.Root>
      <M.Trigger className="relative rounded p-1.5 text-[#b5cbdc] hover:text-cyan" aria-label={t("Notifications, {0} unread", unread)}>
        <Bell className="size-[22px] fill-current/40" />
        {unread > 0 && <span className="absolute -top-0.5 -right-0.5 grid h-4 min-w-4 place-items-center rounded-full bg-critical px-1 text-[10px] font-bold text-white">{unread > 99 ? "99+" : unread}</span>}
      </M.Trigger>
      <M.Portal>
        <M.Content align="end" sideOffset={8} className="z-50 w-[360px] max-w-[calc(100vw-1rem)] rounded-lg border border-line-2 bg-panel shadow-2xl">
          <div className="flex items-center justify-between border-b border-line px-3 py-2 text-[13px]"><span className="font-medium">{tx("Notifications")}</span>{unread > 0 && <button type="button" className="text-xs text-cyan hover:underline" onClick={() => void read(null)}>{tx("Mark all as read")}</button>}</div>
          <div className="max-h-96 overflow-y-auto p-1">
            {!data?.items.length && <p className="p-4 text-center text-[13px] text-soft">{tx("No notifications yet")}</p>}
            {data?.items.map((n) => (
              <M.Item key={n.id} asChild onSelect={() => { if (!n.read) void read([n.id]); }}>
                <Link href={n.link || "/notifications"} className="flex gap-2.5 rounded-md px-2.5 py-2 outline-none data-[highlighted]:bg-panel-2">
                  <span className="mt-1.5 size-2 shrink-0 rounded-full" style={{ background: n.read ? "transparent" : SEV[n.severity], border: `1px solid ${SEV[n.severity]}` }} />
                  <span className="min-w-0"><span className="block text-[13px]">{ts(n.title)}</span><span className="line-clamp-2 text-xs text-dim">{ts(n.body)}</span><span className="text-[11px] text-dim">{ago(n.created_at)}</span></span>
                </Link>
              </M.Item>
            ))}
          </div>
          <M.Item asChild><Link href="/notifications" className="block border-t border-line px-3 py-2 text-center text-[13px] text-cyan outline-none hover:underline">{tx("View all")}</Link></M.Item>
        </M.Content>
      </M.Portal>
    </M.Root>
  );
}

export function TopBar({ onMenu }: { onMenu: () => void }) {
  const { user, can } = useMe();
  const toast = useToast();
  const { data: fresh } = useQuery({ queryKey: ["freshness"], enabled: can("intel.read"), queryFn: () => get<Freshness>("/dashboard/freshness"), refetchInterval: 30_000 });
  const onDashboard = usePathname() === "/dashboard" && can("intel.read");
  const name = user.full_name || user.username;
  const initials = name.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((p) => p.charAt(0)).join("").toUpperCase();
  const color = !fresh ? "dim" : fresh.live ? "healthy" : "medium";
  async function logout() {
    // eslint-disable-next-line @next/next/no-location-assign-relative-destination -- a full load drops all cached data
    try { await api("POST", "/auth/logout"); location.assign("/login"); } catch (e) { toast(e as Error); }
  }
  return (
    <header className="sticky top-0 z-20 flex h-[59px] items-center gap-3 border-b border-line bg-[#020b15ee] px-3 backdrop-blur sm:gap-5 sm:pr-6 sm:pl-6">
      <button type="button" onClick={onMenu} aria-label={t("Open menu")} className="p-1 text-soft lg:hidden"><Menu className="size-6" /></button>
      {can("intel.read") ? <GlobalSearch /> : <div className="flex-1" />}
      <div className="ml-auto flex shrink-0 items-center gap-3 text-[13.5px] sm:gap-4">
        {onDashboard && <DashboardControls className="hidden 2xl:flex" />}
        {fresh && (
          <>
            <span className="hidden items-center gap-2 font-medium md:flex" style={{ color: `var(--color-${color})` }} title={fresh.live ? t("A source synchronized within the last 90 minutes") : t("No source synchronized within the last 90 minutes")}>
              <span className="size-3 rounded-full bg-current shadow-[0_0_8px_currentColor]" />{fresh.live ? t("Live") : t("Stale")}
            </span>
            <span className="hidden text-[#d2e3ef] xl:inline">{tx("Last Update:")} {fresh.last_update ? dateTime(fresh.last_update) : t("no synchronization yet")}</span>
            <span className="hidden h-5 w-px bg-line-2 md:block" />
          </>
        )}
        <LanguageMenu />
        <Notifications />
        <M.Root>
          <M.Trigger className="flex items-center gap-3 rounded-md p-1 hover:text-cyan" aria-label={t("Account menu")}>
            <span className="grid size-[37px] place-items-center rounded-full border border-cyan/40 bg-[linear-gradient(160deg,#0b7f98,#07566e)] text-[15px] font-semibold">{initials}</span>
            <span className="hidden max-w-32 truncate text-[14px] sm:block">{name}</span>
            <ChevronDown className="hidden size-4 sm:block" />
          </M.Trigger>
          <M.Portal>
            <M.Content align="end" sideOffset={8} className="z-50 w-56 rounded-lg border border-line-2 bg-panel p-1.5 text-[13px] shadow-2xl">
              <div className="border-b border-line px-2.5 pt-1 pb-2"><p className="truncate font-medium">{name}</p><p className="truncate text-xs text-dim">{user.email}</p><p className="mt-1 text-xs text-cyan">{ts(user.role_label)}</p></div>
              <M.Item asChild><Link href="/account" className="mt-1 flex items-center gap-2.5 rounded px-2.5 py-2 outline-none data-[highlighted]:bg-panel-2"><CircleUserRound className="size-4" />{tx("Profile and security")}</Link></M.Item>
              <M.Item onSelect={() => void logout()} className="flex cursor-pointer items-center gap-2.5 rounded px-2.5 py-2 outline-none data-[highlighted]:bg-panel-2"><LogOut className="size-4" />{tx("Sign out")}</M.Item>
            </M.Content>
          </M.Portal>
        </M.Root>
      </div>
    </header>
  );
}
