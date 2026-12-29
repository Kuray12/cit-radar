"use client";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { CheckCircle2, XCircle } from "lucide-react";
import { createContext, useCallback, useContext, useState, useSyncExternalStore, type ReactNode } from "react";
import { ApiError } from "@/lib/api";
import { ts } from "@/lib/i18n";
import { Splash } from "./brand";
import { TipProvider } from "./ui";

type Toast = { id: number; text: string; bad: boolean };
const ToastContext = createContext<(text: string | Error, bad?: boolean) => void>(() => undefined);
const noop = () => () => undefined;
export const useToast = () => useContext(ToastContext);

export function Providers({ children }: { children: ReactNode }) {
  const [client] = useState(() => new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 20_000, refetchOnWindowFocus: false,
        retry: (n, e) => n < 2 && !(e instanceof ApiError && e.status >= 400 && e.status < 500),
      },
    },
  }));
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((text: string | Error, bad = text instanceof Error) => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t.slice(-3), { id, text: ts(text instanceof Error ? text.message : text), bad }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), bad ? 8000 : 4000);
  }, []);
  // The server does not know the dictionary, so the interface is drawn in the browser only.
  const ready = useSyncExternalStore(noop, () => true, () => false);
  if (!ready) return <Splash text="" />;
  return (
    <QueryClientProvider client={client}>
      <ToastContext.Provider value={push}>
        <TipProvider>{children}</TipProvider>
        <div aria-live="polite" className="fixed right-4 bottom-4 z-[70] w-80 max-w-[calc(100vw-2rem)] space-y-2">
          {toasts.map((t) => (
            <div key={t.id} className="flex items-start gap-2 rounded-md border border-line-2 bg-panel-2 px-3 py-2.5 text-[13px] shadow-xl">
              {t.bad ? <XCircle className="mt-0.5 size-4 shrink-0 text-critical" /> : <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-healthy" />}
              <span className="min-w-0 break-words">{t.text}</span>
            </div>
          ))}
        </div>
      </ToastContext.Provider>
    </QueryClientProvider>
  );
}
