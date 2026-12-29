"use client";

import { useCallback, useMemo, useSyncExternalStore } from "react";

const EVENT = "citradar:stored";
const subscribe = (fn: () => void) => {
  addEventListener("storage", fn);
  addEventListener(EVENT, fn);
  return () => { removeEventListener("storage", fn); removeEventListener(EVENT, fn); };
};

/** A display preference kept in this browser and shared by every component that uses the key. Never use it for secrets. */
export function useStored<T>(key: string, fallback: T, valid: (v: unknown) => v is T): [T, (v: T) => void] {
  const raw = useSyncExternalStore(subscribe, () => localStorage.getItem(key), () => null);
  const value = useMemo(() => {
    try {
      const v: unknown = raw === null ? null : JSON.parse(raw);
      return valid(v) ? v : fallback;
    } catch { return fallback; }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- fallback and valid are constants of the caller
  }, [raw]);
  const set = useCallback((v: T) => { localStorage.setItem(key, JSON.stringify(v)); dispatchEvent(new Event(EVENT)); }, [key]);
  return [value, set];
}

const isLanguage = (v: unknown): v is string => v === "en" || v === "id";
/** The report language chosen last, so that it is not asked for again. */
export const useReportLanguage = () => useStored<string>("citradar.report.language", "en", isLanguage);
