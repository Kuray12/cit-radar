/* eslint-disable @next/next/no-img-element */
import { t } from "@/lib/i18n";
import { cn } from "@/lib/format";

export const Mark = ({ className }: { className?: string }) => <img src="/brand/logo-mark.svg" alt="" className={cn("h-9 w-auto", className)} />;
export const Wordmark = ({ className }: { className?: string }) => <img src="/brand/logo-wordmark.svg" alt="CIT RADAR" className={cn("h-4 w-auto", className)} />;

export function SidebarLogo({ compact }: { compact: boolean }) {
  return (
    <span className="flex items-center gap-2">
      <Mark className={compact ? "h-8" : "h-9"} />
      {!compact && (
        <span className="min-w-0">
          <Wordmark className="h-[13px]" />
          <span className="mt-1 block text-[8.3px] leading-[1.25] tracking-[.06em] text-soft">SEE EVERY THREAT.<br />UNDERSTAND EVERY MOVE.</span>
        </span>
      )}
    </span>
  );
}
export function Splash({ text = t("Loading") }: { text?: string }) {
  return (
    <div className="grid min-h-dvh place-items-center" role="status">
      <div className="text-center">
        <Mark className="mx-auto h-20 animate-pulse" />
        <Wordmark className="mx-auto mt-4 h-5" />
        <p className="mt-3 text-[13px] text-dim">{text}</p>
      </div>
    </div>
  );
}
