"use client";

import { t, tx } from "@/lib/i18n";
import { Minus, Sparkles, SquarePen } from "lucide-react";
import { useState } from "react";
import { cn } from "@/lib/format";
import { ReportTabs } from "../reports/subject-form";
import { useMe } from "../shell/me";
import { ChatView } from "./chat";
import { useChat } from "./use-chat";

export function AssistantPanel({ className, onMinimize }: { className?: string; onMinimize: () => void }) {
  const { can } = useMe();
  const chat = useChat();
  const [tab, setTab] = useState<"chat" | "report">("chat");
  return (
    <aside aria-label={t("AI Assistant")} className={cn("panel flex min-w-0 flex-col pb-2.5", className)}>
      <header className="flex items-center justify-between px-3.5 pt-3">
        <h2 className="flex items-center gap-2 text-[17px] font-medium"><Sparkles className="size-6 text-cyan" aria-hidden />{tx("AI Assistant")}</h2>
        <span className="flex items-center gap-2">
          {chat.messages.length > 0 && tab === "chat" && <button type="button" onClick={() => void chat.open(null)} aria-label={t("New conversation")} title={t("New conversation")} className="rounded p-1 text-soft hover:text-cyan"><SquarePen className="size-4" /></button>}
          <span className="rounded-md bg-blue px-2 py-px text-[11.5px] font-medium text-white">{tx("Beta")}</span>
          <button type="button" id="assistant-minimize" onClick={onMinimize} aria-label={t("Minimize AI Assistant")} title={t("Minimize AI Assistant")} className="rounded p-1 text-soft hover:text-cyan"><Minus className="size-4" /></button>
        </span>
      </header>
      <div role="tablist" aria-label={t("Assistant mode")} className="mt-1.5 grid grid-cols-2 border-b border-line px-3.5 text-[13px]">
        {([["chat", t("Chat")], ["report", t("Generate Report")]] as const).map(([k, l]) => (
          <button key={k} type="button" role="tab" aria-selected={tab === k} onClick={() => setTab(k)} className={cn("-mb-px border-b-2 py-2", tab === k ? "border-cyan font-medium" : "border-transparent text-soft hover:text-ink")}>{l}</button>
        ))}
      </div>
      {tab === "chat" ? (
        can("ai.use") ? <ChatView chat={chat} /> : <p className="flex-1 p-4 text-[13px] text-soft">{tx("Your role does not include the AI Assistant.")}</p>
      ) : (
        <div className="min-h-0 flex-1 overflow-y-auto p-3.5">{can("reports.generate") ? <ReportTabs compact /> : <p className="text-[13px] text-soft">{tx("Your role cannot generate reports.")}</p>}</div>
      )}
    </aside>
  );
}
