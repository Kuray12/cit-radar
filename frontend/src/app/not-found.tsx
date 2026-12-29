import Link from "next/link";

export default function NotFound() {
  return (
    <main className="grid min-h-dvh place-items-center p-6 text-center">
      <div>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/brand/logo-mark.svg" alt="" className="mx-auto h-16" />
        <h1 className="mt-4 text-xl font-semibold">This page does not exist</h1>
        <Link href="/dashboard" className="mt-2 inline-block text-cyan hover:underline">Go to the dashboard</Link>
      </div>
    </main>
  );
}
