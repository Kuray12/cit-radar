"use client";

import { Check, Languages } from "lucide-react";
import { DropdownMenu as M } from "radix-ui";
import { cn } from "@/lib/format";
import { lang, LANGUAGES, setLanguage, t } from "@/lib/i18n";

export function LanguageMenu({ className }: { className?: string }) {
  const current = lang();
  return (
    <M.Root>
      <M.Trigger className={cn("flex h-9 items-center gap-1.5 rounded-md px-2 text-[13px] text-soft hover:text-cyan", className)} aria-label={t("Language")} title={t("Language")}>
        <Languages className="size-5" aria-hidden /><span className="uppercase">{current}</span>
      </M.Trigger>
      <M.Portal>
        <M.Content align="end" sideOffset={8} className="z-50 w-48 rounded-lg border border-line-2 bg-panel p-1.5 text-[13px] shadow-2xl">
          {LANGUAGES.map(([k, name]) => (
            <M.Item key={k} lang={k} onSelect={() => { if (k !== current) setLanguage(k); }} className="flex cursor-pointer items-center justify-between rounded px-2.5 py-2 outline-none data-[highlighted]:bg-panel-2">
              {name}{k === current && <Check className="size-4 text-cyan" aria-hidden />}
            </M.Item>
          ))}
        </M.Content>
      </M.Portal>
    </M.Root>
  );
}
