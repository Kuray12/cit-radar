"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useEffect, type ReactNode } from "react";
import { get, setCsrf } from "@/lib/api";
import type { Me } from "@/lib/types";
import { Splash } from "../brand";
import { Button, ErrorNote } from "../ui";

const Ctx = createContext<Me | null>(null);
export function useMe(): Me & { can: (p: string) => boolean } {
  const me = useContext(Ctx);
  if (!me) throw new Error(t("useMe is only available inside the application shell"));
  return { ...me, can: (p) => me.permissions.includes(p) };
}

export function MeProvider({ children }: { children: ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  const { data, error, refetch } = useQuery({
    queryKey: ["me"], staleTime: 60_000, refetchOnWindowFocus: true,
    // The token must be set before any child component can send a request.
    queryFn: async () => { const me = await get<Me>("/auth/me"); setCsrf(me.csrf_token); return me; },
  });
  const forced = !!data && (data.user.must_change_password || data.mfa_setup_required) && path !== "/account";
  useEffect(() => { if (forced) router.replace("/account"); }, [forced, router]);
  if (error) return <div className="mx-auto max-w-md p-8"><ErrorNote error={error} /><Button onClick={() => void refetch()}>{tx("Try again")}</Button></div>;
  if (!data || forced) return <Splash />;
  return <Ctx.Provider value={data}>{children}</Ctx.Provider>;
}

export function Gate({ perm, children }: { perm: string; children: ReactNode }) {
  const { can } = useMe();
  if (can(perm)) return <>{children}</>;
  return <div className="panel p-8 text-center"><p className="font-medium">{tx("You do not have access to this page")}</p><p className="mt-1 text-[13px] text-soft">{tx("It needs the permission {0}. Ask an administrator.", perm)}</p></div>;
}
