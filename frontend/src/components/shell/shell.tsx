"use client";

import { tx } from "@/lib/i18n";
import { useState, useSyncExternalStore, type ReactNode } from "react";
import { cn } from "@/lib/format";
import { MeProvider } from "./me";
import { Sidebar } from "./sidebar";
import { TopBar } from "./topbar";

const KEY = "citradar.sidebar";
const subscribe = (fn: () => void) => { addEventListener("storage", fn); return () => removeEventListener("storage", fn); };

export function Shell({ children }: { children: ReactNode }) {
  const compact = useSyncExternalStore(subscribe, () => localStorage.getItem(KEY) === "compact", () => false);
  const [open, setOpen] = useState(false);
  const toggle = () => { localStorage.setItem(KEY, compact ? "full" : "compact"); dispatchEvent(new Event("storage")); };
  return (
    <MeProvider>
      <a href="#content" className="sr-only z-50 rounded bg-cyan px-3 py-2 text-[#02131f] focus:not-sr-only focus:fixed focus:top-2 focus:left-2">{tx("Skip to content")}</a>
      <Sidebar compact={compact} onToggle={toggle} open={open} onClose={() => setOpen(false)} />
      <div className={cn("transition-[padding]", compact ? "lg:pl-16" : "lg:pl-[216px]")}>
        <TopBar onMenu={() => setOpen(true)} />
        <main id="content" className="p-3 lg:px-3">{children}</main>
      </div>
    </MeProvider>
  );
}
