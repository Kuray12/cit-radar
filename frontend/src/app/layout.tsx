import "@fontsource-variable/roboto";
import "./globals.css";
import type { Metadata, Viewport } from "next";
import { cookies, headers } from "next/headers";
import Script from "next/script";
import type { ReactNode } from "react";
import { Providers } from "@/components/providers";
import { isLang, LANG_COOKIE } from "@/lib/i18n";

const TAGLINE = "See every threat. Understand every move.";

export async function generateMetadata(): Promise<Metadata> {
  const h = await headers();
  const host = h.get("x-forwarded-host") ?? h.get("host") ?? "localhost";
  const proto = h.get("x-forwarded-proto") ?? "http";
  return {
    metadataBase: new URL(process.env.CITRADAR_PUBLIC_URL ?? `${proto}://${host}`),
    title: { default: "CIT RADAR", template: "%s | CIT RADAR" },
    description: TAGLINE,
    applicationName: "CIT RADAR",
    robots: { index: false, follow: false },
    icons: {
      icon: [{ url: "/favicon.svg", type: "image/svg+xml" }, { url: "/favicon-32x32.png", sizes: "32x32" }, { url: "/favicon.ico", sizes: "48x48" }],
      apple: "/apple-icon.png",
    },
    manifest: "/manifest.webmanifest",
    openGraph: { title: "CIT RADAR", description: TAGLINE, siteName: "CIT RADAR", images: ["/brand/og-image.png"] },
  };
}
export const viewport: Viewport = { themeColor: "#020a14" };

export default async function RootLayout({ children }: { children: ReactNode }) {
  const chosen = (await cookies()).get(LANG_COOKIE)?.value;
  const lang = isLang(chosen) ? chosen : "en";
  return (
    <html lang={lang}>
      <body>
        {lang !== "en" && <Script src={`/i18n/${lang}.js`} strategy="beforeInteractive" nonce={(await headers()).get("x-nonce") ?? undefined} />}
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
