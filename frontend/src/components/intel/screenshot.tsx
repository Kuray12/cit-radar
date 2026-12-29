"use client";

import { Camera } from "lucide-react";
import { useState } from "react";
import { url } from "@/lib/api";
import { t, tx } from "@/lib/i18n";
import { Button, Dialog, Loading, Panel } from "../ui";

const address = (id: number) => url(`/intel/ransomware/${id}/screenshot`);

/** Picture of a leak-site post. Our server passes it on, so the browser never contacts the source. */
function Picture({ id, name, tall }: { id: number; name: string; tall?: boolean }) {
  const [state, setState] = useState<"loading" | "ready" | "failed">("loading");
  return (
    <div>
      {state === "loading" && <Loading rows={4} />}
      {state === "failed" ? <p className="text-[13px] text-soft">{tx("The screenshot cannot be loaded from ransomware.live right now.")}</p> : (
        <a href={address(id)} target="_blank" rel="noopener noreferrer" title={t("Open in full size")} className={`block overflow-y-auto rounded border border-line bg-black ${tall ? "max-h-[68dvh]" : "max-h-[460px]"} ${state === "ready" ? "" : "h-0 border-0"}`}>
          {/* eslint-disable-next-line @next/next/no-img-element -- the picture needs the session and must not be cached by the image optimizer */}
          <img src={address(id)} alt={t("Leak-site post about {0}", name)} onLoad={() => setState("ready")} onError={() => setState("failed")} className="w-full" />
        </a>
      )}
      <p className="mt-2 text-xs text-dim">{tx("Taken by ransomware.live from the group's leak site. It shows the claim, not proof of an attack, and may contain stolen data. Do not pass it on.")}</p>
    </div>
  );
}

export const ScreenshotPanel = ({ id, name }: { id: number; name: string }) => <Panel title={t("Leak-site screenshot")}><Picture id={id} name={name} /></Panel>;

export function ScreenshotButton({ id, name }: { id: number; name: string }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button size="icon" variant="ghost" aria-label={t("Show the screenshot of {0}", name)} title={t("Leak-site screenshot")} onClick={() => setOpen(true)}><Camera className="size-4" /></Button>
      <Dialog open={open} onClose={() => setOpen(false)} title={name} description={t("Leak-site screenshot")} wide>{open && <Picture id={id} name={name} tall />}</Dialog>
    </>
  );
}
