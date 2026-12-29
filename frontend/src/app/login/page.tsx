"use client";

import { tx } from "@/lib/i18n";
import { Suspense } from "react";
import { LanguageMenu } from "@/components/language";
import { LoginForm } from "@/components/login-form";

export default function LoginPage() {
  return (
    <main className="relative grid min-h-dvh place-items-center overflow-hidden bg-[#010812] bg-[url(/brand/login-bg.webp)] bg-cover bg-center px-4 py-6">
      <LanguageMenu className="absolute top-4 right-4 z-10" />
      <div className="flex w-full max-w-[576px] flex-col sm:pt-6 items-center">
        <Suspense><LoginForm /></Suspense>
        <p className="mt-6 text-center text-[15px] text-[#9db0cf]">{tx("© 2026 CIT RADAR. All rights reserved.")}</p>
      </div>
    </main>
  );
}
