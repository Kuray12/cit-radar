"use client";

import { t, ts, tx } from "@/lib/i18n";
import { Eye, EyeOff, Loader2, LockKeyhole, LogIn, ShieldCheck, UserRound } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, ApiError, setCsrf } from "@/lib/api";
import type { Me } from "@/lib/types";
import { Mark, Wordmark } from "./brand";

/** Only paths inside this application are valid redirect targets. */
function safeNext(value: string | null): string {
  if (!value) return "/dashboard";
  try {
    const u = new URL(value, location.origin);
    return u.origin === location.origin && !u.pathname.startsWith("/login") ? u.pathname + u.search : "/dashboard";
  } catch {
    return "/dashboard";
  }
}

const box = "flex h-[60px] items-center gap-5 rounded-[11px] border border-[#1c3b55] bg-[#071c2fcc] px-4 focus-within:border-cyan focus-within:shadow-[0_0_0_1px_#12e2f550,0_0_18px_#12e2f522]";
const input = "h-full min-w-0 flex-1 bg-transparent text-[18px] text-ink outline-none placeholder:text-[#a5b7cf]";

export function LoginForm() {
  const router = useRouter();
  const params = useSearchParams();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [step, setStep] = useState<"password" | "otp">("password");
  const [show, setShow] = useState(false);
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const me = await api<Me>("POST", "/auth/login", { username, password, remember, otp: step === "otp" ? otp : null });
      setCsrf(me.csrf_token);
      router.replace(safeNext(params.get("next")));
    } catch (err) {
      const message = err instanceof ApiError ? err.message : t("Sign-in failed. Try again.");
      if (message === "otp_required") setStep("otp");
      else if (message === "otp_invalid") { setError(t("The code is incorrect or was already used.")); setOtp(""); }
      else setError(ts(message));
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="flex w-full flex-col rounded-[22px] border border-[#2587bd] bg-[linear-gradient(180deg,#020d1af2,#01070ff5)] px-5 pt-12 pb-10 shadow-[0_0_60px_#0a5c9640] sm:min-h-[682px] sm:px-[46px]">
      <Mark className="mx-auto h-[98px]" />
      <h1 className="mt-5"><Wordmark className="mx-auto h-[34px] max-w-full" /></h1>
      <p className="mt-4 text-center text-[11px] tracking-[.13em] text-[#c3cbe0] sm:text-[15px] sm:tracking-[.19em]">SEE EVERY THREAT. UNDERSTAND EVERY MOVE.</p>
      <div className="relative mx-auto mt-7 h-px w-[290px] max-w-full bg-[linear-gradient(90deg,transparent,#0e7fa8,transparent)]" aria-hidden>
        <span className="absolute top-1/2 left-1/2 size-[9px] -translate-1/2 rounded-full bg-cyan shadow-[0_0_12px_#12e2f5]" />
      </div>

      <div className="mt-7 space-y-[17px]">
        {step === "password" ? (
          <>
            <div className={box}>
              <UserRound className="size-7 shrink-0" strokeWidth={1.7} aria-hidden />
              <input className={input} aria-label={t("Username or Email")} placeholder={t("Username or Email")} autoComplete="username" autoCapitalize="none" spellCheck={false} required autoFocus value={username} onChange={(e) => setUsername(e.target.value)} />
            </div>
            <div className={box}>
              <LockKeyhole className="size-7 shrink-0" strokeWidth={1.7} aria-hidden />
              <input className={input} aria-label={t("Password")} placeholder={t("Password")} type={show ? "text" : "password"} autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
              <button type="button" onClick={() => setShow(!show)} aria-label={show ? t("Hide password") : t("Show password")} aria-pressed={show} className="-mr-1 grid size-9 place-items-center rounded text-ink hover:text-cyan">
                {show ? <Eye className="size-6" strokeWidth={1.7} /> : <EyeOff className="size-6" strokeWidth={1.7} />}
              </button>
            </div>
          </>
        ) : (
          <>
            <p className="text-center text-sm text-soft">{tx("Enter the six-digit code from your authenticator app.")}</p>
            <div className={box}>
              <ShieldCheck className="size-7 shrink-0" strokeWidth={1.7} aria-hidden />
              <input className={`${input} tracking-[.3em]`} aria-label={t("Authentication code")} placeholder="000000" inputMode="numeric" autoComplete="one-time-code" pattern="\d{6}" maxLength={6} required autoFocus value={otp} onChange={(e) => setOtp(e.target.value.replace(/\D/g, ""))} />
            </div>
          </>
        )}
      </div>

      {step === "password" && (
        <label className="mt-[18px] flex w-fit cursor-pointer items-center gap-3 text-[16px]">
          <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} className="peer sr-only" />
          <span className="grid size-[22px] place-items-center rounded-[5px] border-[1.5px] border-[#dbe8f5] text-transparent peer-checked:border-cyan peer-checked:bg-cyan peer-checked:text-[#02131f] peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-cyan" aria-hidden>✓</span>{tx("Remember Me")}</label>
      )}
      <button type="submit" disabled={busy} className="mt-[22px] flex h-[55px] items-center justify-center gap-3 rounded-[9px] bg-[linear-gradient(90deg,#08d3fb,#06bdf5)] text-[20px] font-medium text-[#05263a] transition hover:brightness-110 disabled:opacity-70">
        {busy ? <Loader2 className="size-6 animate-spin" aria-hidden /> : <LogIn className="size-6" aria-hidden />}
        {step === "otp" ? t("Verify") : t("Sign In")}
      </button>
      {error && <p role="alert" className="mt-4 rounded-md border border-critical/40 bg-critical/10 px-3 py-2 text-center text-sm">{error}</p>}
      {step === "otp" && <button type="button" className="mt-4 text-sm text-soft hover:text-cyan" onClick={() => { setStep("password"); setOtp(""); setError(""); }}>{tx("Back to sign-in")}</button>}
    </form>
  );
}
