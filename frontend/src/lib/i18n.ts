import { createElement, Fragment, type ReactNode } from "react";

export const LANGUAGES = [["en", "English"], ["id", "Bahasa Indonesia"], ["zh", "简体中文"], ["ja", "日本語"], ["es", "Español"], ["fr", "Français"]] as const;
export type Lang = (typeof LANGUAGES)[number][0];
export const LANG_COOKIE = "citradar_lang";
export const isLang = (v: unknown): v is Lang => LANGUAGES.some(([k]) => k === v);

/**
 * The layout loads /i18n/<language>.js before any other script, so texts are translated from the first line of code on,
 * also those in module constants. The English text is the key. Changing the language reloads the page.
 */
declare global { var __I18N: { lang: Lang; text: Record<string, string> } | undefined }
const pack = () => globalThis.__I18N;
export const lang = (): Lang => pack()?.lang ?? "en";
export const locale = () => ({ en: "en-US", id: "id-ID", zh: "zh-CN", ja: "ja-JP", es: "es-ES", fr: "fr-FR" })[lang()];

type Value = string | number | null | undefined;
const fill = (s: string, args: Value[]) => s.replace(/\{(\d)\}/g, (_, i: string) => String(args[Number(i)] ?? ""));
/** Translate a text of the interface. {0}, {1} stand for the values that follow. */
export const t = (key: string, ...args: Value[]): string => fill(pack()?.text[key] ?? key, args);
/** The same for JSX, where values can be elements. */
export function tx(key: string, ...args: ReactNode[]): ReactNode {
  if (args.every((a) => a === null || a === undefined || typeof a !== "object")) return t(key, ...args.map((a) => (typeof a === "boolean" ? "" : (a as Value))));
  return (pack()?.text[key] ?? key).split(/(\{\d\})/).map((p, i) => createElement(Fragment, { key: i }, /^\{\d\}$/.test(p) ? args[Number(p[1])] : p));
}

/** A value inside a sentence, such as "critical", has its translation under the capitalized word. */
function inner(v: string): string {
  const word = /^[a-z][a-z ]+$/.test(v) && pack()?.text[v] === undefined ? pack()?.text[v.charAt(0).toUpperCase() + v.slice(1)] : undefined;
  return word?.toLowerCase() ?? ts(v);
}
let patterns: [RegExp, string][] | undefined;
const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** Translate a text the server wrote, which already contains its values. Unknown texts stay as they are. */
export function ts(text: string): string {
  const p = pack();
  if (!p || !text) return text;
  const exact = p.text[text];
  if (exact !== undefined) return exact;
  // The most specific pattern comes first: the one with the most fixed text.
  patterns ??= Object.entries(p.text).filter(([k]) => k.includes("{0}") && k.replace(/\{\d\}/g, "").trim().length > 4)
    .sort((a, b) => b[0].replace(/\{\d\}/g, "").length - a[0].replace(/\{\d\}/g, "").length)
    .map(([k, v]) => [new RegExp(`^${k.split(/\{\d\}/).map(escape).join("([\\s\\S]+?)")}$`), v]);
  for (const [re, to] of patterns) {
    const m = re.exec(text);
    if (m) return fill(to, m.slice(1).map((v) => (v.length < text.length ? inner(v) : v)));
  }
  return text;
}

export function setLanguage(next: Lang) {
  document.cookie = `${LANG_COOKIE}=${next}; path=/; max-age=31536000; samesite=lax${location.protocol === "https:" ? "; secure" : ""}`;
  location.reload();
}
