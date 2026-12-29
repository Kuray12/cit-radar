import type { Metadata } from "next";
import { Suspense } from "react";
import { LoginForm } from "@/components/login-form";

export const metadata: Metadata = { title: "Sign In" };

export default function LoginPage() {
  return (
    <main className="relative grid min-h-dvh place-items-center overflow-hidden bg-[#010812] bg-[url(/brand/login-bg.webp)] bg-cover bg-center px-4 py-6">
      <div className="flex w-full max-w-[576px] flex-col sm:pt-6 items-center">
        <Suspense><LoginForm /></Suspense>
        <p className="mt-6 text-center text-[15px] text-[#9db0cf]">© 2026 CIT RADAR. All rights reserved.</p>
      </div>
    </main>
  );
}
