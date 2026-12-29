import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { Severity } from "./types";

export const cn = (...v: ClassValue[]) => twMerge(clsx(v));
export const num = (v: number | null | undefined) => (v === null || v === undefined ? "—" : v.toLocaleString("en-US"));
export const compact = (v: number) => (v < 10000 ? num(v) : new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(v));
export const pct = (v: number | null | undefined, digits = 1) => (v === null || v === undefined ? "—" : `${(v * 100).toFixed(digits)}%`);
export const money = (v: number | null | undefined, currency = "USD") =>
  v === null || v === undefined ? "—" : new Intl.NumberFormat("en-US", { style: "currency", currency, maximumFractionDigits: v !== 0 && Math.abs(v) < 1 ? 6 : 2 }).format(v);

const parts = (v: string, o: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat("en-GB", o).format(new Date(v));
export const dateTime = (v: string | null | undefined) =>
  v ? parts(v, { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }) : "—";
export const day = (v: string | null | undefined) => (v ? parts(v, { day: "2-digit", month: "short", year: "numeric" }) : "—");
export const clock = (v: string) => parts(v, { hour: "2-digit", minute: "2-digit", hour12: false });

export function ago(v: string | null | undefined): string {
  if (!v) return "never";
  const s = Math.round((Date.now() - new Date(v).getTime()) / 1000);
  if (s < -45) return `in ${span(-s)}`;
  return s < 45 ? "just now" : `${span(s)} ago`;
}
function span(s: number): string {
  for (const [size, name] of [[86400, "day"], [3600, "hour"], [60, "minute"]] as const) {
    const n = Math.round(s / size);
    if (s >= size * 0.95) return `${n} ${name}${n === 1 ? "" : "s"}`;
  }
  return `${s} seconds`;
}
export const bytes = (v: number) => (v >= 1048576 ? `${(v / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(v / 1024))} KB`);
export const human = (v: string) => v.replace(/[_-]+/g, " ").replace(/\b(ai|ioc|cve|kev|cisa|osv|nvd|ip|url)\b/gi, (c) => c.toUpperCase()).replace(/^\w/, (c) => c.toUpperCase());

export const SEV: Record<Severity, string> = {
  critical: "var(--color-critical)", high: "var(--color-high)", medium: "var(--color-medium)", low: "var(--color-low)", info: "var(--color-info)", unrated: "var(--color-dim)",
};
/** Only http(s) links from collected data become clickable. */
export const safeUrl = (v: unknown): string | undefined => (typeof v === "string" && /^https?:\/\//i.test(v) && !/^https?:\/\/[^/]*\.onion/i.test(v) ? v : undefined);
/** Indicators are shown defanged so they are not opened by accident. */
export const defang = (v: string) => v.replace(/^http/i, "hxxp").replace(/\.(?=[^./]*(?:[/:?]|$))/, "[.]");
