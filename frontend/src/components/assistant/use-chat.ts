"use client";

import { t } from "@/lib/i18n";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useRef, useState } from "react";
import { get, stream } from "@/lib/api";
import type { ChatMessage, Step } from "@/lib/types";

/** Conversation state, shared by the dashboard panel and the assistant page. */
export function useChat() {
  const qc = useQueryClient();
  const [id, setId] = useState<number | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [steps, setSteps] = useState<Step[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const temp = useRef(-1);

  const send = useCallback(async (text: string) => {
    const message = text.trim();
    if (!message || busy) return;
    setBusy(true);
    setError("");
    setSteps([]);
    setMessages((m) => [...m, { id: temp.current--, role: "user", content: message, meta: {} }]);
    let answered = false;
    try {
      await stream("/ai/chat", { message, conversation_id: id }, (event, data) => {
        if (event === "conversation") setId((data as { id: number }).id);
        if (event === "step") setSteps((s) => [...s, data as Step]);
        if (event === "error") { answered = true; setError((data as { message: string }).message); }
        if (event === "answer") { answered = true; setMessages((m) => [...m, data as ChatMessage]); }
      });
      if (!answered) setError(t("The connection ended before the answer was complete."));
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
    void qc.invalidateQueries({ queryKey: ["conversations"] });
  }, [busy, id, qc]);

  const open = useCallback(async (next: number | null) => {
    setError("");
    setSteps([]);
    setId(next);
    setMessages(next === null ? [] : (await get<{ messages: ChatMessage[] }>(`/ai/conversations/${next}`)).messages);
  }, []);
  return { id, messages, steps, busy, error, send, open };
}
export type Chat = ReturnType<typeof useChat>;
