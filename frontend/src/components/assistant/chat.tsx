"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { SendHorizontal } from "lucide-react";
import Link from "next/link";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { get } from "@/lib/api";
import { useMe } from "../shell/me";
import { ErrorNote } from "../ui";
import { BotAvatar, Message, Steps } from "./message";
import type { Chat } from "./use-chat";

const EXAMPLES = [
  t("Which vulnerabilities are listed in CISA KEV and have high EPSS scores?"), t("Compare this week's threat landscape with last week"),
  t("Summarize ransomware activity in Indonesia"), t("Analyze CVE-2024-3400 and create a PDF report"),
];

export function ChatView({ chat }: { chat: Chat }) {
  const { can } = useMe();
  const [text, setText] = useState("");
  const end = useRef<HTMLDivElement>(null);
  const { data: status } = useQuery({ queryKey: ["ai-status"], queryFn: () => get<{ enabled: boolean; model: string | null }>("/ai/status") });
  const { messages, steps, busy, error } = chat;
  useEffect(() => { if (messages.length) end.current?.parentElement?.scrollTo({ top: end.current.offsetTop, behavior: "smooth" }); }, [messages.length, steps.length, busy]);
  const submit = (e: FormEvent) => { e.preventDefault(); void chat.send(text); setText(""); };
  return (
    <>
      <div className="relative min-h-0 flex-1 space-y-3 overflow-y-auto px-3 py-3" aria-live="polite">
        {!messages.length && (
          <div className="flex gap-2">
            <BotAvatar />
            <div className="min-w-0 flex-1 space-y-2.5 rounded-lg border border-line-2 bg-panel-2/60 p-3 text-[13px]">
              <p>{tx("Ask about CVEs, IOCs, threat actors, ransomware, phishing or incidents. Answers use only the intelligence collected here and cite their sources.")}</p>
              {status && !status.model && <p className="text-medium">{tx("No AI model is configured, so answers list the evidence without analysis.")}{can("ai.settings.manage") && <> <Link href="/integration/ai" className="underline">{tx("Add a provider")}</Link></>}</p>}
              <ul className="space-y-1.5">{EXAMPLES.map((x) => <li key={x}><button type="button" onClick={() => void chat.send(x)} className="w-full rounded border border-line-2 px-2.5 py-1.5 text-left text-soft hover:border-cyan hover:text-ink">{x}</button></li>)}</ul>
            </div>
          </div>
        )}
        {messages.map((m) => <Message key={m.id} m={m} />)}
        {busy && <div className="flex gap-2"><BotAvatar /><div className="flex-1 rounded-lg border border-line-2 bg-panel-2/60 p-3"><Steps steps={steps} busy /></div></div>}
        {error && <ErrorNote error={error} />}
        <div ref={end} />
      </div>
      <form onSubmit={submit} className="mx-2.5 flex items-center rounded-lg border border-line-2 bg-[#0a2033] focus-within:border-cyan">
        <textarea value={text} onChange={(e) => setText(e.target.value)} rows={1} maxLength={4000} aria-label={t("Ask anything about threats")} placeholder={t("Ask anything about threats...")}
          onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); e.currentTarget.form?.requestSubmit(); } }}
          className="field-sizing-content max-h-28 min-h-9 flex-1 resize-none bg-transparent px-3 py-2 text-[13.5px] outline-none placeholder:text-soft" />
        <button type="submit" disabled={busy || !text.trim()} aria-label={t("Send")} className="m-0.5 grid h-8 w-9 place-items-center rounded-md bg-teal/25 text-cyan hover:bg-teal/45 disabled:opacity-60"><SendHorizontal className="size-5 fill-current" /></button>
      </form>
    </>
  );
}
