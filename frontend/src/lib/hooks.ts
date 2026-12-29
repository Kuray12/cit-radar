"use client";

import { useQueryClient } from "@tanstack/react-query";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { useToast } from "@/components/providers";

/** Run a change, show its result, and refresh the given queries. Returns whether it worked. */
export function useAction(...keys: string[]) {
  const qc = useQueryClient();
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  async function run(name: string, action: () => Promise<unknown>, done?: string): Promise<boolean> {
    setBusy(name);
    try {
      await action();
      if (done) toast(done);
      return true;
    } catch (e) {
      toast(e as Error);
      return false;
    } finally {
      await Promise.all(keys.map((k) => qc.invalidateQueries({ queryKey: [k] })));
      setBusy(null);
    }
  }
  return { busy, run };
}

/** The active tab is kept in the address. */
export function useTab<K extends string>(tabs: readonly (readonly [K, string])[]): [K, (k: K) => void] {
  const router = useRouter();
  const path = usePathname();
  const value = useSearchParams().get("tab");
  const first = tabs[0]?.[0] as K;
  return [tabs.find(([k]) => k === value)?.[0] ?? first, (k) => router.replace(k === first ? path : `${path}?tab=${k}`, { scroll: false })];
}
