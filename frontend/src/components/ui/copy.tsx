"use client";

import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { t, tx } from "@/lib/i18n";
import { cn } from "@/lib/format";

/** Copy text. Browsers offer the clipboard API only over HTTPS and on localhost, so plain HTTP needs the older way. */
async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard) { await navigator.clipboard.writeText(text); return true; }
  } catch { /* use the older way */ }
  const el = document.createElement("textarea");
  el.value = text; el.style.position = "fixed"; el.style.opacity = "0";
  document.body.append(el); el.select();
  const ok = document.execCommand("copy");
  el.remove();
  return ok;
}

export function CopyButton({ text, className, label }: { text: string; className?: string; label?: string }) {
  const [done, setDone] = useState(false);
  const copy = () => void copyText(text).then((ok) => { if (ok) { setDone(true); setTimeout(() => setDone(false), 2000); } });
  return (
    <button type="button" onClick={copy} aria-label={label ?? t("Copy")} className={cn("inline-flex shrink-0 items-center justify-center gap-2 text-[13px] font-medium hover:text-cyan", className)}>
      {done ? <Check className="size-4 text-healthy" aria-hidden /> : <Copy className="size-4" aria-hidden />}<span aria-live="polite">{done ? tx("Copied") : tx("Copy")}</span>
    </button>
  );
}
