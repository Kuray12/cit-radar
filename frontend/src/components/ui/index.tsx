"use client";

import { t, ts, tx } from "@/lib/i18n";
import { cva, type VariantProps } from "class-variance-authority";
import { AlertTriangle, ChevronLeft, ChevronRight, Inbox, Loader2, X } from "lucide-react";
import Link from "next/link";
import { Dialog as D, Switch as S, Tooltip as T } from "radix-ui";
import { useId, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import { cn, human, num, SEV } from "@/lib/format";
import type { Severity } from "@/lib/types";

const button = cva(
  "inline-flex items-center justify-center gap-2 rounded-md font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-50",
  {
    variants: {
      variant: {
        primary: "bg-cyan text-[#02131f] hover:bg-[#6ff1fb]",
        outline: "border border-line-2 bg-panel text-ink hover:border-cyan hover:text-cyan",
        ghost: "text-soft hover:bg-panel-2 hover:text-ink",
        danger: "border border-critical/50 bg-critical/10 text-[#ff8390] hover:bg-critical/20",
      },
      size: { sm: "h-8 px-3 text-[13px] max-md:h-10", md: "h-9 px-4 text-sm max-md:h-11", icon: "size-8 max-md:size-10" },
    },
    defaultVariants: { variant: "outline", size: "sm" },
  },
);
type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & VariantProps<typeof button> & { busy?: boolean };
export function Button({ variant, size, busy, className, children, disabled, type = "button", ...rest }: ButtonProps) {
  return (
    <button type={type} className={cn(button({ variant, size }), className)} disabled={disabled || busy} {...rest}>
      {busy && <Loader2 className="size-4 animate-spin" aria-hidden />}
      {children}
    </button>
  );
}
export const buttonClass = button;

export function Panel({ title, icon, action, children, className, bodyClass }: { title?: ReactNode; icon?: ReactNode; action?: ReactNode; children: ReactNode; className?: string; bodyClass?: string }) {
  return (
    <section className={cn("panel flex min-w-0 flex-col", className)}>
      {(title || action) && (
        <header className="flex min-h-11 flex-wrap items-center justify-between gap-2 px-4 py-2">
          <h2 className="flex items-center gap-2.5 text-[15px] font-medium">{icon}{title}</h2>
          {action}
        </header>
      )}
      <div className={cn("min-h-0 flex-1 px-4 pb-4", !title && "pt-4", bodyClass)}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, description, actions }: { title: ReactNode; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold break-words">{title}</h1>
        {description && <p className="mt-0.5 max-w-3xl text-[13px] text-soft">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}

export function Badge({ children, color = "var(--color-soft)", className }: { children: ReactNode; color?: string; className?: string }) {
  return (
    <span className={cn("inline-flex items-center rounded-[5px] border px-1.5 py-px text-[11px] font-medium whitespace-nowrap", className)}
      style={{ color, borderColor: `color-mix(in srgb, ${color} 45%, transparent)`, background: `color-mix(in srgb, ${color} 14%, transparent)` }}>
      {children}
    </span>
  );
}
export const SeverityBadge = ({ value }: { value: string }) => <Badge color={SEV[value as Severity] ?? SEV.unrated}>{human(value)}</Badge>;

const STATUS: Record<string, string> = {
  connected: "healthy", healthy: "healthy", success: "healthy", succeeded: "healthy", completed: "healthy", verified: "healthy", validated: "healthy", active: "healthy",
  confirmed: "healthy", high: "healthy", configured: "healthy", passed: "healthy", correlated: "blue", running: "blue", syncing: "blue", reported: "blue", single_source: "blue",
  queued: "blue", medium: "medium", degraded: "medium", partial: "medium", credentials_required: "medium", unconfirmed: "medium", unconfirmed_claim: "medium", reported_claim: "medium", unverified: "medium",
  missing: "medium", timeout: "medium", blocked: "medium", denied: "medium", low: "high", error: "critical", failed: "critical", failure: "critical", down: "critical", locked: "critical",
};
export const StatusBadge = ({ value, label }: { value: string; label?: string }) => <Badge color={`var(--color-${STATUS[value] ?? "soft"})`}>{label ?? human(value)}</Badge>;

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={cn("field h-8 w-full px-2.5 text-[13px]", className)} {...rest} />;
}
export function Textarea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea className={cn("field w-full px-2.5 py-2 text-[13px]", className)} {...rest} />;
}
export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select className={cn("field h-8 max-w-full px-2 pr-7 text-[13px]", className)} {...rest}>{children}</select>;
}
export function Field({ label, hint, children, className }: { label: string; hint?: ReactNode; children: (id: string) => ReactNode; className?: string }) {
  const id = useId();
  return (
    <div className={cn("min-w-0 space-y-1", className)}>
      <label htmlFor={id} className="block text-[13px] text-soft">{label}</label>
      {children(id)}
      {hint && <p className="text-xs text-dim">{hint}</p>}
    </div>
  );
}
export function Switch({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <S.Root checked={checked} onCheckedChange={onChange} aria-label={label} disabled={disabled}
      className="relative h-5 w-9 shrink-0 rounded-full border border-line-2 bg-panel-2 transition-colors disabled:opacity-50 data-[state=checked]:border-cyan data-[state=checked]:bg-cyan/30">
      <S.Thumb className="block size-3.5 translate-x-0.5 rounded-full bg-dim transition-transform data-[state=checked]:translate-x-[18px] data-[state=checked]:bg-cyan" />
    </S.Root>
  );
}
export function Check({ checked, onChange, children }: { checked: boolean; onChange: (v: boolean) => void; children: ReactNode }) {
  return (
    <label className="flex cursor-pointer items-center gap-2 text-[13px]">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} className="size-4 accent-[#12e2f5]" />
      {children}
    </label>
  );
}

export function Dialog({ open, onClose, title, description, children, wide }: { open: boolean; onClose: () => void; title: string; description?: string; children: ReactNode; wide?: boolean }) {
  return (
    <D.Root open={open} onOpenChange={(o) => !o && onClose()}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-50 bg-[#00060dcc]" />
        <D.Content aria-describedby={description ? undefined : ""} className={cn("fixed top-1/2 left-1/2 z-50 max-h-[90dvh] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-lg border border-line-2 bg-panel p-4 shadow-2xl sm:p-5 max-sm:w-[calc(100vw-1rem)]", wide ? "max-w-3xl" : "max-w-lg")}>
          <div className="mb-4 flex items-start justify-between gap-4">
            <div>
              <D.Title className="text-base font-semibold">{title}</D.Title>
              {description && <D.Description className="mt-0.5 text-[13px] text-soft">{description}</D.Description>}
            </div>
            <D.Close className="rounded p-1 text-soft hover:text-ink max-md:p-3" aria-label={t("Close")}><X className="size-4" /></D.Close>
          </div>
          {children}
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}

export function Tip({ text, children, side = "right" }: { text: string; children: ReactNode; side?: "right" | "top" | "bottom" }) {
  return (
    <T.Root delayDuration={150}>
      <T.Trigger asChild>{children}</T.Trigger>
      <T.Portal><T.Content side={side} sideOffset={8} className="z-[60] max-w-64 rounded border border-line-2 bg-panel-2 px-2 py-1 text-xs text-ink shadow-lg">{text}</T.Content></T.Portal>
    </T.Root>
  );
}
export const TipProvider = T.Provider;

export const Skeleton = ({ className }: { className?: string }) => <div className={cn("animate-pulse rounded bg-panel-2", className)} />;
export function Loading({ rows = 6 }: { rows?: number }) {
  return <div className="space-y-2 py-2" role="status" aria-label={t("Loading")}>{Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-7" />)}</div>;
}
export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1.5 px-4 py-8 text-center">
      <Inbox className="size-6 text-dim" aria-hidden />
      <p className="text-sm font-medium">{title}</p>
      {children && <div className="max-w-md text-[13px] text-soft">{children}</div>}
    </div>
  );
}
export function ErrorNote({ error, retry }: { error: unknown; retry?: () => void }) {
  return (
    <div role="alert" className="my-2 flex flex-wrap items-center gap-3 rounded-md border border-critical/40 bg-critical/10 px-3 py-2 text-[13px]">
      <AlertTriangle className="size-4 shrink-0 text-critical" aria-hidden />
      <span className="min-w-0 flex-1 break-words">{ts(error instanceof Error ? error.message : String(error))}</span>
      {retry && <Button onClick={retry}>{tx("Try again")}</Button>}
    </div>
  );
}

export function Tabs<K extends string>({ tabs, value, onChange, label }: { tabs: readonly (readonly [K, string])[]; value: K; onChange: (k: K) => void; label: string }) {
  return (
    <div role="tablist" aria-label={label} className="mb-4 flex gap-1 overflow-x-auto border-b border-line">
      {tabs.map(([key, text]) => (
        <button key={key} role="tab" type="button" aria-selected={value === key} onClick={() => onChange(key)}
          className={cn("-mb-px border-b-2 px-3 py-2 text-[13px] whitespace-nowrap", value === key ? "border-cyan text-cyan" : "border-transparent text-soft hover:text-ink")}>
          {text}
        </button>
      ))}
    </div>
  );
}

export interface Column<T> { key: string; head: string; cell: (row: T) => ReactNode; sort?: string; className?: string; right?: boolean }
export function DataTable<T>({ rows, columns, rowKey, sort, onSort }: { rows: T[]; columns: Column<T>[]; rowKey: (r: T) => string | number; sort?: { by: string; dir: "asc" | "desc" }; onSort?: (by: string) => void }) {
  const sortable = columns.filter((c) => c.sort);
  return (
    <div className="overflow-x-auto">
      {onSort && sortable.length > 0 && rows.length > 1 && (
        <div className="flex items-center gap-2 pb-2 text-[13px] text-soft md:hidden">
          <Select aria-label={t("Sort by")} className="min-w-0 flex-1" value={sort?.by ?? ""} onChange={(e) => e.target.value && onSort(e.target.value)}>
            {!sort?.by && <option value="">{t("Sort by")}</option>}
            {sortable.map((c) => <option key={c.key} value={c.sort}>{t("Sort: {0}", c.head)}</option>)}
          </Select>
          {sort?.by && <Button size="icon" aria-label={t("Reverse the order")} onClick={() => onSort(sort.by)}>{sort.dir === "asc" ? "↑" : "↓"}</Button>}
        </div>
      )}
      <table className="stack w-full border-collapse text-[13px]">
        <thead>
          <tr className="border-b border-line text-left text-xs text-dim">
            {columns.map((c) => (
              <th key={c.key} scope="col" className={cn("px-2.5 py-2 font-medium whitespace-nowrap", c.right && "text-right")} aria-sort={sort && c.sort === sort.by ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}>
                {c.sort && onSort
                  ? <button type="button" className="hover:text-ink" onClick={() => onSort(c.sort as string)}>{c.head}{sort?.by === c.sort ? (sort.dir === "asc" ? " ↑" : " ↓") : ""}</button>
                  : c.head}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={rowKey(r)} className="border-b border-line/50 align-top hover:bg-panel-2/50">
              {columns.map((c) => <td key={c.key} data-label={c.head} className={cn("px-2.5 py-2", c.right && "text-right tabular-nums", c.className)}><div className="contents">{c.cell(r)}</div></td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function Pager({ page, size, total, onPage }: { page: number; size: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / size));
  return (
    <nav aria-label={t("Pages")} className="flex items-center justify-between gap-3 pt-3 text-[13px] text-soft">
      <span className="tabular-nums">{total ? t("{0}–{1} of {2}", num((page - 1) * size + 1), num(Math.min(page * size, total)), num(total)) : t("0 results")}</span>
      <span className="flex items-center gap-2">
        <Button size="icon" aria-label={t("Previous page")} disabled={page <= 1} onClick={() => onPage(page - 1)}><ChevronLeft className="size-4" /></Button>
        <span className="tabular-nums">{num(page)} / {num(pages)}</span>
        <Button size="icon" aria-label={t("Next page")} disabled={page >= pages} onClick={() => onPage(page + 1)}><ChevronRight className="size-4" /></Button>
      </span>
    </nav>
  );
}

export function KV({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(90px,38%)_minmax(0,1fr)] gap-x-4 sm:grid-cols-[minmax(110px,auto)_minmax(0,1fr)] gap-y-2 text-[13px]">
      {items.filter(([, v]) => v !== null && v !== undefined && v !== "" && v !== false).map(([k, v]) => (
        <div key={k} className="contents"><dt className="text-dim">{k}</dt><dd className="min-w-0 break-words">{v}</dd></div>
      ))}
    </dl>
  );
}
export function Stat({ label, value, note }: { label: string; value: ReactNode; note?: ReactNode }) {
  return (
    <div className="panel px-4 py-3">
      <p className="text-[13px] text-soft">{label}</p>
      <p className="mt-1 text-2xl font-semibold tabular-nums">{value}</p>
      {note && <p className="mt-0.5 text-xs text-dim">{note}</p>}
    </div>
  );
}
export const TextLink = ({ href, children, className }: { href: string; children: ReactNode; className?: string }) => <Link href={href} className={cn("text-cyan hover:underline", className)}>{children}</Link>;
export function ExtLink({ href, children }: { href: string | undefined; children: ReactNode }) {
  return href ? <a href={href} target="_blank" rel="noopener noreferrer nofollow" className="break-all text-cyan hover:underline">{children}</a> : <>{children}</>;
}
