"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { MessageSquarePlus, Trash2 } from "lucide-react";
import { ChatView } from "@/components/assistant/chat";
import { useChat } from "@/components/assistant/use-chat";
import { useToast } from "@/components/providers";
import { Gate } from "@/components/shell/me";
import { Button, PageHeader } from "@/components/ui";
import { api, get } from "@/lib/api";
import { ago, cn } from "@/lib/format";

function View() {
  const chat = useChat();
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["conversations"], queryFn: () => get<{ id: number; title: string; updated_at: string }[]>("/ai/conversations") });
  const remove = async (id: number) => {
    try {
      await api("DELETE", `/ai/conversations/${id}`);
      if (chat.id === id) await chat.open(null);
      await qc.invalidateQueries({ queryKey: ["conversations"] });
    } catch (e) { toast(e as Error); }
  };
  return (
    <>
      <PageHeader title={t("AI Assistant")} description={t("Investigate the collected intelligence. Every statement cites the record and source it comes from.")} actions={<Button onClick={() => void chat.open(null)}><MessageSquarePlus className="size-4" aria-hidden />{tx("New conversation")}</Button>} />
      <div className="grid gap-3 lg:grid-cols-[260px_minmax(0,1fr)]">
        <section className="panel order-2 max-h-72 overflow-y-auto p-2 lg:order-1 lg:h-[calc(100dvh-10rem)] lg:max-h-none" aria-label={t("Conversation history")}>
          {!data?.length && <p className="p-3 text-[13px] text-soft">{tx("Your conversations are kept here.")}</p>}
          {data?.map((c) => (
            <div key={c.id} className={cn("group flex items-center rounded-md", chat.id === c.id && "bg-panel-2")}>
              <button type="button" onClick={() => chat.open(c.id).catch((e: Error) => toast(e))} className="min-w-0 flex-1 px-2.5 py-2 text-left"><span className="block truncate text-[13px]">{c.title}</span><span className="text-[11px] text-dim">{ago(c.updated_at)}</span></button>
              <button type="button" onClick={() => void remove(c.id)} aria-label={t("Delete conversation {0}", c.title)} className="p-2 text-dim opacity-0 group-hover:opacity-100 hover:text-critical focus-visible:opacity-100"><Trash2 className="size-4" /></button>
            </div>
          ))}
        </section>
        <section className="panel order-1 flex h-[calc(100dvh-10rem)] min-h-96 min-w-0 flex-col pb-2.5 lg:order-2"><ChatView chat={chat} /></section>
      </div>
    </>
  );
}
export default function AssistantPage() {
  return <Gate perm="ai.use"><View /></Gate>;
}
