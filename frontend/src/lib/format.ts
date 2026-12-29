import { locale, t } from "@/lib/i18n";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { Severity } from "./types";

export const cn = (...v: ClassValue[]) => twMerge(clsx(v));
export const num = (v: number | null | undefined) => (v === null || v === undefined ? "—" : v.toLocaleString(locale()));
/** A number with a fixed count of decimals, in the notation of the chosen language. */
export const dec = (v: number, digits = 1) => v.toLocaleString(locale(), { minimumFractionDigits: digits, maximumFractionDigits: digits });
export const compact = (v: number) => (v < 10000 ? num(v) : new Intl.NumberFormat(locale(), { notation: "compact", maximumFractionDigits: 1 }).format(v));
export const pct = (v: number | null | undefined, digits = 1) => (v === null || v === undefined ? "—" : `${dec(v * 100, digits)}%`);
export const money = (v: number | null | undefined, currency = "USD") =>
  v === null || v === undefined ? "—" : new Intl.NumberFormat(locale(), { style: "currency", currency, maximumFractionDigits: v !== 0 && Math.abs(v) < 1 ? 6 : 2 }).format(v);

const parts = (v: string, o: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat(locale() === "en-US" ? "en-GB" : locale(), o).format(new Date(v));
export const dateTime = (v: string | null | undefined) =>
  v ? parts(v, { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }) : "—";
export const day = (v: string | null | undefined) => (v ? parts(v, { day: "2-digit", month: "short", year: "numeric" }) : "—");
export const clock = (v: string) => parts(v, { hour: "2-digit", minute: "2-digit", hour12: false });

const AGO = [[86400, "{0} day ago", "{0} days ago", "in {0} day", "in {0} days"], [3600, "{0} hour ago", "{0} hours ago", "in {0} hour", "in {0} hours"], [60, "{0} minute ago", "{0} minutes ago", "in {0} minute", "in {0} minutes"]] as const;
export function ago(v: string | null | undefined): string {
  if (!v) return t("never");
  const diff = Math.round((Date.now() - new Date(v).getTime()) / 1000);
  const s = Math.abs(diff);
  if (s < 45) return t("just now");
  for (const [size, one, many, inOne, inMany] of AGO) {
    const n = Math.round(s / size);
    if (s >= size * 0.95) return t(diff < 0 ? (n === 1 ? inOne : inMany) : n === 1 ? one : many, n);
  }
  return t(diff < 0 ? "in {0} seconds" : "{0} seconds ago", s);
}
export const bytes = (v: number) => (v >= 1048576 ? `${dec(v / 1048576)} MB` : `${Math.max(1, Math.round(v / 1024))} KB`);
const words = (v: string) => v.replace(/[_-]+/g, " ").replace(/\b(ai|ioc|cve|kev|cisa|osv|nvd|ip|url)\b/gi, (c) => c.toUpperCase()).replace(/^\w/, (c) => c.toUpperCase());
export function countryName(code: string): string {
  try { return new Intl.DisplayNames([locale()], { type: "region" }).of(code) ?? code; } catch { return code; }
}
export const human = (v: string) => t(words(v));

export const SEV: Record<Severity, string> = {
  critical: "var(--color-critical)", high: "var(--color-high)", medium: "var(--color-medium)", low: "var(--color-low)", info: "var(--color-info)", unrated: "var(--color-dim)",
};
/** Only http(s) links from collected data become clickable. */
export const safeUrl = (v: unknown): string | undefined => (typeof v === "string" && /^https?:\/\//i.test(v) && !/^https?:\/\/[^/]*\.onion/i.test(v) ? v : undefined);
/** Indicators are shown defanged so they are not opened by accident. */
export const defang = (v: string) => v.replace(/^http/i, "hxxp").replace(/\.(?=[^./]*(?:[/:?]|$))/, "[.]");
